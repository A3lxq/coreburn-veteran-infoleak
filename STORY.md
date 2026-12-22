# Case File 4: coreburnd, two mitigations and one blind spot

Fenwick finally does something right: canary and PIE both land on
unit four in the same release. Dax Oyelaran pulls the new binary down
expecting a harder audit. `readelf` confirms both are real -- a
`__stack_chk_fail` call sitting right where it should, an `ET_DYN`
header where there used to be a fixed `ET_EXEC` one. On paper, this
unit just got two serious mitigations at once.

The overflow he used last time is still there, still at the same
offset. He sends the old payload out of habit more than hope, and the
canary does exactly its job -- the connection dies, the log shows a
clean abort, nothing more. That part of the fix is real too.

What never got asked is whether the thing protecting the overflow
protects anything *else*. The format-string bug in `NOTE` was never a
buffer overflow to begin with -- it doesn't touch a local buffer's
bounds, doesn't corrupt a saved frame, never gets anywhere near the
canary's own check. PIE slows him down for exactly as long as it takes
to leak one pointer. After that, the write doesn't care what
mitigation list the compiler flags say are on. It just writes.

Two mitigations, one bug that was never in their blast radius. Dax
writes that sentence almost verbatim into the report, because it's
the only way to make the next audit ask the right question: not "is a
mitigation on," but "on for *what*."
