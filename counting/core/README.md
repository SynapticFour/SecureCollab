# encrypted-counting

Count answers that nobody can read. Participants encrypt their answers and prove that they are
valid. Three key holders share one key; any two of them open only the sums, once.

**Not reviewed by an independent cryptographer. Do not use it with real answers.**

The library does no input and output, keeps no clock and takes its random numbers from the caller.
The protocol, its promises and its limits are in `PROTOCOL.md`.
