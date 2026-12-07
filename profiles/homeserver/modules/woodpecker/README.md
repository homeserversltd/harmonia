# Woodpecker

Harmonia compares the household CI server and agent unit files (`woodpecker-server.service`, `woodpecker-agent.service`) and the Nginx site for `ci.home.arpa` with their declared versions. The ladder backs up replaced files and reloads systemd after the file step. It does not change the server and agent environment files, credentials, or service data.
