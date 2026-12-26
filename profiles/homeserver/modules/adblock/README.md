# Ad blocking

Harmonia checks the HomeServer DNS blocklist through `network/unbound-dns-blocklist/verify-the-unbound-blocklist-currentness`. A stale result calls `network/unbound-dns-blocklist/converge-the-unbound-blocklist-from-its-declared-sources-now`; a current list needs no update. The DNS service tool owns the generated blocklist; Harmonia does not copy or write that file directly.
