# A TCB status list other than ["uptodate"] is allowed only with a non-empty
# acknowledgement string: the release is an emergency TCB recovery.
def tcb_list_ok($list; $ack):
  ($list | map(ascii_downcase)) == ["uptodate"] or ($ack | type == "string" and length > 0);
