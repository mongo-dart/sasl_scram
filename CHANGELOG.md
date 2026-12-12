# Changelog

## 0.1.3

- Optimize calculation - PR#3
  "Almost all of the CPU time of a SCRAM authentication goes into ClientFirst.hi, which runs HMAC once per iteration (4096 by default on PostgreSQL, 15000 on MongoDB for SCRAM-SHA-256). This PR makes it about 3 times faster for SHA-256 when warm, and about 6 times faster for the first authentication in a process, without changing any result."

## 0.1.2

- Updated dependencies and Lint fixes

## 0.1.1

- Fixed a problem with extended unicode chars in password

## 0.1.0

- Initial version.
