# A TCB status list is ["uptodate"] or ["uptodate", "outofdate"]. Nothing else.
def tcb_list_ok($list):
  ($list | map(ascii_downcase) | unique) as $l
  | $l == ["uptodate"] or $l == ["outofdate", "uptodate"];
