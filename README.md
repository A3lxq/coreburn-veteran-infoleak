# Fenwick Systems -- coreburnd (veteran/infoleak build)

![banner](banner.jpeg)

**Difficulty: Veteran tier.** The fourth box of **Coreburn**, an
8-tier binary-exploitation/pwn ladder -- a separate ladder from
[The Halcyon Protocol](https://github.com/A3lxq?tab=repositories&q=synnefo-)
series, auditing "Fenwick Systems," a legacy C-services vendor that
never modernized, one network service per tier, mitigations toggled
on deliberately as the ladder climbs.

This box: canary and PIE are both compiled in now, on top of the NX
this ladder has had since the beginner tier. The old `ECHO` overflow
is still physically present at the same offset -- try the beginner
tier's own payload against it and the canary catches it
(`*** stack smashing detected ***`). That's real; it's just not this
tier's lesson. The actual primitive is the `NOTE` format-string bug
from the intermediate tier, now pushed further: used for both an
arbitrary **read** (leak this PIE binary's randomized load base) and
an arbitrary **write** (`%n`, to flip a control flag and get a shell
directly, with no ROP chain at all). The write never touches a
stack buffer or a return address, so the canary -- which only fires
when a buffer-based overflow reaches a function's epilogue -- never
even enters the picture. 10 real scoring flags, no decoys.

**Mitigations compiled into this build:** NX, canary, PIE.
`-fstack-protector-all -pie -fPIE` (no `-fno-stack-protector`, no
`-no-pie`, still no `-z execstack`).

**Why there's no ret2libc chain on this tier.** PIE means the binary's
own addresses move every process start, so a fixed `pop_rdi_gadget` /
`system@plt` address (the beginner/intermediate tiers' approach)
isn't available any more without a leak first. Rather than make you
leak a PIE base *and then* build a full ROP chain through it, this
tier's write primitive targets something simpler and more direct: a
single global flag the server itself checks after every `NOTE`. Flip
it to the right value and the server spawns your shell for you --
that's the "hijack control flow" this tier is actually testing: can
you turn an arbitrary 16-bit write into a changed program decision,
at an address you had to leak to even find.

> "Canary never checks a buffer that was never overflowed; PIE just
> means you need the leak before the write, not that the write stops
> working." — see [`STORY.md`](STORY.md) for the full case file.

## The service

Connect with `nc <host> <port>`. Commands:

- `HELP` -- usage text.
- `NOTE <len>\n<len raw bytes>` -- your data becomes `dprintf`'s own
  format string (no arguments supplied). `%N$p` reads; a correctly
  positioned `%N$hn` writes through whatever pointer you've planted
  in your own payload bytes and can reach via `%N$`.
- `PROVE <hex>` -- submit the leaked `&vuln_note` value (a
  PIE-relative address) for flag 3.
- `ECHO <len>\n<len raw bytes>` -- the original overflow. Canary
  catches a naive attempt on this build.

The compiled service binary (with your deployment's own flag 2 already
patched in) is downloadable read-only from the second exposed port,
e.g. `GET /coreburnd`, so you can read its symbol table (`nm`) for the
static offsets you'll need once you have a leak.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source
(`docker/Dockerfile`, `docker/coreburnd.c`, `docker/entrypoint.sh`,
the per-team `CTF_SECRET`/HMAC flag scheme) which the orchestrator
pulls in as a git submodule under its own
`boxes-src/coreburn-veteran-infoleak/`.

To build and run it standalone for testing (from this repo's root):
```bash
docker build -t ctf-boxes/coreburn-veteran-infoleak:latest -f docker/Dockerfile .
docker run -d -e CTF_SECRET=<any-string> -p 7604:7604 -p 7704:7704 \
    ctf-boxes/coreburn-veteran-infoleak:latest
```

`docker/exploit_test.py <port> <path-to-downloaded-binary>` is a
reference solve script exercising the full intended path (PIE leak →
checkpoint → format-string write → spawned shell → OS-foothold
chain) end to end against a running instance. It never hardcodes a
runtime address; it reads static symbol offsets from whatever binary
you point it at with `nm`, same as you'd do by hand.

## More

- [`STORY.md`](STORY.md) — the in-universe case file
