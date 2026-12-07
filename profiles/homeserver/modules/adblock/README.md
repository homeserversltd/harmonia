# Ad blocking

Harmonia checks the HomeServer DNS blocklist through `network/dns/blocklist/verify`. A stale result calls `network/dns/blocklist/converge`; a current list needs no update. The DNS service tool owns the generated blocklist; Harmonia does not copy or write that file directly.
