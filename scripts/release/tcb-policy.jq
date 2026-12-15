# A TCB status list is ["uptodate"], or with a non-blank acknowledgement string
# (an emergency TCB recovery release) ["uptodate", "outofdate"]. Nothing else.
def tcb_list_ok($list; $ack):
  ($list | map(ascii_downcase) | unique) as $l
  | $l == ["uptodate"]
    or ($l == ["outofdate", "uptodate"] and ($ack | type == "string" and test("\\S")));
