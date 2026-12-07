# File Browser

Harmonia compares `filebrowser.service` and its Nginx site configuration with the declared files. The ladder backs up replaced files and reloads systemd after the file step. It leaves `/etc/filebrowser/filebrowser.db` and the files under `/mnt/nas` untouched.
