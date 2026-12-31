# Load test

`load/run.sh` measures one instance and a cluster of three, in about four minutes after the build. Set
`CARGO_BUILD_TARGET=x86_64-unknown-linux-musl` to measure the binary the image ships, as here.

## Results

Measured on 2026-12-30, on a shared virtual machine with 4 CPUs. Each instance had one CPU, the client another, and all
instances shared one disk. Runs differ by about 15%, so read these as sizes, not as exact numbers.

| Requests a second         | 1 instance, 1 CPU | 1 instance, 3 CPUs | 3 instances, 1 CPU each |
| ------------------------- | ----------------- | ------------------ | ----------------------- |
| Password logins           | 45                | 95 to 111          | 108 to 119              |
| Refreshes                 | 820 to 1,240      | 1,890 to 2,280     | 1,810 to 2,070          |
| Client credentials        | 1,750 to 2,310    | 4,230 to 4,860     | 3,720 to 4,360          |

| One request at a time            | Median | 99th percentile |
| -------------------------------- | ------ | --------------- |
| Password login                   | 21 ms  | 26 ms           |
| Refresh, one instance            | 1.2 ms | 2.3 ms          |
| Refresh through the leader of 3  | 2.0 ms | 3.6 ms          |
| Refresh through a follower       | 2.2 ms | 4.2 ms          |

An instance uses 35 MB when idle, and used 54 MB at most on one CPU. The leader of three reached 153 MB in one run and 81
MB in another.

## What it says

- **Password logins grow with the instances:** three do 2.4 to 2.6 times what one does. Hashing takes nearly all of the
  time, so plan one CPU for about 40 logins a second. The plan guessed 15.
- **Refreshes and tokens stop at the leader.** Three instances do about twice what one does, and then the CPU of the leader
  is full while the others are at 70%. With one CPU that is about 2,000 refreshes a second. Each writes the new token and
  an event, so about 4,000 writes. Past that, give the leader more CPU: more instances do not help. A real cluster has a
  network in between and is slower.
- **The audit log is what fills the disk.** The store grew by about 0.8 KB for each token issued. 100,000 a day is 75 MB a
  day, or about 7 GB in the 90 days that events are kept, on every instance. Lower `IDENTITY_EVENT_RETENTION` when that is
  too much.

- **Remembering which apps a session was used for costs nothing to notice.** It is one more small row in the transaction of
  the code. On its own, that transaction took 1.02 ms with it and 1.01 ms without, less than two runs differ.

- **A webhook of every event costs about a fifth of the tokens, at most.** One instance on one CPU that was asked for as many
  tokens as it could give did 14% fewer in one run and 21% fewer in another, measured on 2026-12-31. The calls came after
  the tokens: about 20,000 waited when the load ended, and they were gone 15 seconds later, at 1,400 a second. An install that
  signs people in never gets near this. Pick only the kinds you need and most of the cost is gone.

## What was decided

- **The allocator stays the one of musl.** mimalloc did 11% more logins and 28% to 36% more token requests on three CPUs. It
  also raised the idle memory from 35 to 49 MB, over the target of 40, and added a C library. The numbers above are far
  beyond what an install of this size needs. It is three lines to change.
- **One hash at a time for each CPU stays.** The CPU is full at that number, so more would only wait longer and take 19 MB
  each.
- **One read connection for each CPU stays,** which is what Hiqlite does on its own. It was not varied, because reads were
  never what ran out.
