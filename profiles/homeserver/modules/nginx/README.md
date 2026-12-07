# Nginx

Harmonia compares the declared HomeServer Nginx configuration, TLS parameters, site definitions, and `nginx.service` with the appliance's files. The ladder backs up replacements, validates configuration when reconciling enabled-site links, and runs a systemd reload step. Service data, TLS certificates and private keys, and Nginx logs are outside this module.
