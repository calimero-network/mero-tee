// A local stand-in for the backup bucket (and, with -mdma, for mdma), and a
// load generator that speaks to mdma as nodes do.
package main

import (
	"archive/tar"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type object struct {
	Size    int64
	MD5     string
	Created time.Time
	Members []string // path|sha256
}

var (
	mu        sync.Mutex
	objects   = map[string]*object{}
	confirmed = map[string]time.Time{} // object -> when mdma confirmed it
	puts      []time.Time
	broken    int
	reports   []map[string]any
	down      atomic.Bool
	asMdma    = flag.Bool("mdma", false, "answer as mdma too")
	readDelay = flag.Duration("read-delay", 0, "added to every object read")
	load      = flag.String("load", "", "mdma URL: generate load instead")
	keys      = flag.String("keys", "", "JSON list of node keys (PEM)")
	rate      = flag.Float64("rate", 10, "node rounds a second (one link and one report each)")
	forSec    = flag.Int("seconds", 60, "how long")
	burst     = flag.Bool("burst", false, "all nodes at once, once")
)

func drop(w http.ResponseWriter) {
	if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
		c.Close()
	}
}

func put(w http.ResponseWriter, r *http.Request) {
	name := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/"), "/", 2)[1]
	mu.Lock()
	puts = append(puts, time.Now())
	mu.Unlock()
	sum := md5.New()
	body := io.TeeReader(r.Body, sum)
	var members []string
	size := int64(0)
	if *asMdma {
		counted := &counter{r: body}
		t := tar.NewReader(counted)
		for {
			h, err := t.Next()
			if err != nil {
				break
			}
			inner := sha256.New()
			io.Copy(inner, t)
			members = append(members, h.Name+"|"+hex.EncodeToString(inner.Sum(nil)))
		}
		io.Copy(io.Discard, counted)
		size = counted.n
	} else {
		size, _ = io.Copy(io.Discard, body)
	}
	got := base64.StdEncoding.EncodeToString(sum.Sum(nil))
	mu.Lock()
	defer mu.Unlock()
	switch {
	case size != r.ContentLength:
		broken++
		return
	case got != r.Header.Get("Content-MD5") || r.Header.Get("x-goog-content-length-range") != fmt.Sprintf("%d,%d", size, size):
		w.WriteHeader(400)
	case objects[name] != nil:
		w.WriteHeader(412)
	default:
		objects[name] = &object{size, got, time.Now(), members}
		w.Header().Set("x-goog-hash", "md5="+got)
		w.Header().Set("x-goog-stored-content-length", fmt.Sprint(size))
	}
}

type counter struct {
	r io.Reader
	n int64
}

func (c *counter) Read(p []byte) (int, error) { n, err := c.r.Read(p); c.n += int64(n); return n, err }

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func handle(w http.ResponseWriter, r *http.Request) {
	bucket := strings.HasPrefix(r.Host, "storage.")
	if bucket && down.Load() {
		drop(w)
		return
	}
	switch {
	case r.Method == "PUT":
		put(w, r)
	case strings.HasSuffix(r.URL.Path, "/token"):
		reply(w, map[string]any{"access_token": "t", "expires_in": 3600, "token_type": "Bearer"})
	case strings.HasPrefix(r.URL.Path, "/storage/v1/b/"):
		time.Sleep(*readDelay)
		name, _ := url.PathUnescape(strings.SplitN(r.URL.EscapedPath(), "/o/", 2)[1])
		mu.Lock()
		o := objects[name]
		mu.Unlock()
		if o == nil {
			w.WriteHeader(404)
			return
		}
		reply(w, map[string]any{"size": fmt.Sprint(o.Size), "md5Hash": o.MD5, "timeCreated": o.Created.UTC().Format(time.RFC3339Nano)})
	case *asMdma && strings.HasSuffix(r.URL.Path, "/uploads"):
		var q struct{ Sha256 string }
		json.NewDecoder(r.Body).Decode(&q)
		name := "v1/" + time.Now().UTC().Format("2006-01-02") + "/" + q.Sha256 + ".tar"
		reply(w, map[string]any{"object": name, "url": "https://storage.googleapis.com/bucket/" + name + "?X-Goog-Signature=x"})
	case *asMdma && strings.HasSuffix(r.URL.Path, "/report"):
		var q map[string]any
		json.NewDecoder(r.Body).Decode(&q)
		mu.Lock()
		defer mu.Unlock()
		q["at"] = float64(time.Now().UnixMilli()) / 1000
		reports = append(reports, q)
		ok := false
		if u, _ := q["uploaded"].(map[string]any); u != nil {
			if down.Load() {
				w.WriteHeader(503)
				return
			}
			name := u["object"].(string)
			o := objects[name]
			ok = o != nil && o.MD5 == u["md5"] && float64(o.Size) == u["size"]
			if _, seen := confirmed[name]; ok && !seen {
				confirmed[name] = time.Now()
			}
		}
		reply(w, map[string]any{"confirmed": ok, "bucket": "bucket"})
	default:
		w.WriteHeader(404)
	}
}

func control(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/down":
		down.Store(true)
	case "/up":
		down.Store(false)
	case "/reports":
		mu.Lock()
		defer mu.Unlock()
		reply(w, reports)
	case "/stats":
		mu.Lock()
		defer mu.Unlock()
		files := map[string][]any{}
		bytes := int64(0)
		for name, o := range objects {
			bytes += o.Size
			at, ok := confirmed[name]
			for _, m := range o.Members {
				t := 0.0
				if ok {
					t = float64(at.UnixMilli()) / 1000
				}
				files[m] = append(files[m], t)
			}
		}
		times := []float64{}
		for _, p := range puts {
			times = append(times, float64(p.UnixMilli())/1000)
		}
		reply(w, map[string]any{"files": files, "puts": times, "objects": len(objects), "bytes": bytes, "broken": broken, "reports": len(reports)})
	}
}

// ---- load

func signed(client *http.Client, base, path string, key *ecdsa.PrivateKey, spki string, fields map[string]any) (map[string]any, time.Duration, error) {
	fields["audience"], fields["issuedAt"] = base, time.Now().Unix()
	body, _ := json.Marshal(fields)
	sum := sha256.Sum256(append([]byte("calimero.node-backup.v1\n"), body...))
	sig, _ := key.Sign(rand.Reader, sum[:], crypto.SHA256)
	target := *load + "/api/node-backups/" + path
	req, _ := http.NewRequest("POST", target, bytes.NewReader(body))
	req.Header.Set("X-Node-Key", spki)
	req.Header.Set("X-Node-Signature", base64.StdEncoding.EncodeToString(sig))
	start := time.Now()
	res, err := client.Do(req)
	if err != nil {
		return nil, time.Since(start), err
	}
	defer res.Body.Close()
	var out map[string]any
	json.NewDecoder(res.Body).Decode(&out)
	took := time.Since(start)
	if res.StatusCode != 200 {
		return nil, took, fmt.Errorf("%d %v", res.StatusCode, out)
	}
	return out, took, nil
}

func pct(d []float64, p float64) float64 {
	if len(d) == 0 {
		return -1
	}
	sort.Float64s(d)
	return d[int(p*float64(len(d)-1))]
}

func generate() {
	raw, _ := os.ReadFile(*keys)
	var pems []string
	json.Unmarshal(raw, &pems)
	audience := os.Getenv("AUDIENCE")
	// A connection per request, as the helper makes them.
	client := &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	var links, reps []float64
	var failed atomic.Int64
	var first atomic.Value
	var wg sync.WaitGroup
	var m sync.Mutex
	round := func(i int) {
		defer wg.Done()
		block, _ := pem.Decode([]byte(pems[i%len(pems)]))
		k, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			panic(err)
		}
		der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
		spki := base64.StdEncoding.EncodeToString(der)
		content := []byte(fmt.Sprintf("round %d %d", i, time.Now().UnixNano()))
		sha, sum := sha256.Sum256(content), md5.Sum(content)
		check := base64.StdEncoding.EncodeToString(sum[:])
		link, a, err := signed(client, audience, "uploads", k, spki, map[string]any{"action": "upload", "sha256": hex.EncodeToString(sha[:]), "md5": check, "size": len(content)})
		if err == nil {
			req, _ := http.NewRequest("PUT", link["url"].(string), bytes.NewReader(content))
			req.Header.Set("Content-MD5", check)
			req.Header.Set("x-goog-content-length-range", fmt.Sprintf("%d,%d", len(content), len(content)))
			req.Header.Set("x-goog-if-generation-match", "0")
			var res *http.Response
			if res, err = client.Do(req); err == nil {
				res.Body.Close()
			}
		}
		var b time.Duration
		if err == nil {
			var out map[string]any
			out, b, err = signed(client, audience, "report", k, spki, map[string]any{"action": "report", "pendingSince": nil, "error": nil,
				"uploaded": map[string]any{"object": link["object"], "md5": check, "size": len(content)}})
			if err == nil && out["confirmed"] != true {
				err = fmt.Errorf("not confirmed")
			}
		}
		if err != nil {
			failed.Add(1)
			first.CompareAndSwap(nil, err.Error())
			return
		}
		m.Lock()
		links, reps = append(links, a.Seconds()*1000), append(reps, b.Seconds()*1000)
		m.Unlock()
	}
	start := time.Now()
	n := int(*rate * float64(*forSec))
	if *burst {
		n = len(pems)
	}
	for i := 0; i < n; i++ {
		if !*burst {
			time.Sleep(time.Until(start.Add(time.Duration(float64(i) / *rate * float64(time.Second)))))
		}
		wg.Add(1)
		go round(i)
	}
	wg.Wait()
	took := time.Since(start).Seconds()
	all := append(append([]float64{}, links...), reps...)
	json.NewEncoder(os.Stdout).Encode(map[string]any{"requests": len(all), "requests_per_s": float64(len(all)) / took, "failed": failed.Load(), "first_error": first.Load(),
		"p50_ms": pct(all, .5), "p99_ms": pct(all, .99), "max_ms": pct(all, 1), "link_p99_ms": pct(links, .99), "report_p99_ms": pct(reps, .99)})
}

func main() {
	flag.Parse()
	if *load != "" {
		generate()
		return
	}
	go http.ListenAndServe("127.0.0.1:9000", http.HandlerFunc(control))
	s := &http.Server{Addr: "127.0.0.1:443", Handler: http.HandlerFunc(handle), TLSConfig: &tls.Config{NextProtos: []string{"http/1.1"}}}
	panic(s.ListenAndServeTLS("cert.pem", "key.pem"))
}
