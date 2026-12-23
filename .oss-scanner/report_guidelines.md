# How we would like reports written

Keep reports short and factual, with one root cause per report.

## Title

Name the effect and its trigger in sentence case, without the package name
or private names, for example "Event loop stall from incomplete unknown
HTTP/3 frames".

## Sections

- Summary: who can do what, and the consequence, in one or two sentences.
- Details: the cause in the code, and the RFC section it fails to follow,
  if any.
- Proof of concept: a self-contained Python script or unit test which uses
  the public API or sends datagrams to it, and the result you measured.
- Impact: whether clients, servers or both are affected, whether it takes a
  completed handshake, whether other connections are affected and whether
  the process recovers.
- Affected versions: the first and last affected releases, if known.

Give the full CVSS 3.1 vector, starting with `CVSS:3.1/`, and the most
specific CWE.
