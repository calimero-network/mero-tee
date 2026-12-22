# Distinct {"mrtd": <96 hex>, "rtmr0": <96 hex>} objects; \A..\z because `$`
# also matches before a trailing newline.
def distinct_pairs:
  type == "array" and all(.[]; type == "object"
    and (.mrtd | type == "string" and test("\\A[0-9A-Fa-f]{96}\\z"))
    and (.rtmr0 | type == "string" and test("\\A[0-9A-Fa-f]{96}\\z")))
  and (map([.mrtd, .rtmr0] | map(ascii_downcase)) | length == (unique | length));

# A policy lists 1 to 32 of them.
def firmware_pairs_ok: distinct_pairs and length >= 1 and length <= 32;

def pairs_lowered: map({mrtd: (.mrtd | ascii_downcase), rtmr0: (.rtmr0 | ascii_downcase)});

def firmware_pairs_lower:
  if firmware_pairs_ok then pairs_lowered else error("not a list of valid firmware pairs") end;

# `$retired` is retired-firmware-pairs.json read with --slurpfile. Keeps the pairs it does not name.
def unretired($retired):
  if ($retired | length) == 1 and ($retired[0] | distinct_pairs)
  then ($retired[0] | pairs_lowered) as $r | map(select(([.] | pairs_lowered) - $r != []))
  else error("retired-firmware-pairs.json is not a list of firmware pairs") end;

# A node profile's pairs. A release from before pairs has one MRTD and one RTMR0, which are its pair.
def node_profile_pairs:
  if has("allowed_firmware") then .allowed_firmware
  elif (.allowed_mrtd | length) == 1 and (.allowed_rtmr0 | length) == 1
  then [{mrtd: .allowed_mrtd[0], rtmr0: .allowed_rtmr0[0]}]
  else null end;

def distinct_in_order: reduce .[] as $v ([]; if index([$v]) then . else . + [$v] end);

# The legacy per-register list a pair list implies: its values, once each, in pair order.
def pair_register($key): map(.[$key]) | distinct_in_order;

# `$p` is a profile or policy object holding the pair list `$pairs_key` and the
# legacy lists `$mrtd_key` and `$rtmr0_key`, which must be what the pairs imply.
def firmware_fields_ok($pairs_key; $mrtd_key; $rtmr0_key):
  (.[$pairs_key] | firmware_pairs_ok)
  and ((.[$mrtd_key] | map(ascii_downcase)) == (.[$pairs_key] | map(.mrtd | ascii_downcase) | distinct_in_order))
  and ((.[$rtmr0_key] | map(ascii_downcase)) == (.[$pairs_key] | map(.rtmr0 | ascii_downcase) | distinct_in_order));

# Release verifiers: a release from before firmware pairs has none; one that has
# them must list valid pairs its MRTD and RTMR0 lists derive from.
def node_profile_firmware_ok:
  (has("allowed_firmware") | not) or firmware_fields_ok("allowed_firmware"; "allowed_mrtd"; "allowed_rtmr0");

def kms_policy_firmware_ok:
  . as $p | all(["kms", "node"][];
    . as $role | $p
    | (has("\($role)_allowed_firmware") | not)
      or firmware_fields_ok("\($role)_allowed_firmware"; "\($role)_allowed_mrtd"; "\($role)_allowed_rtmr0"));
