# FileBrowser Quantum

Harmonia compares `filebrowser.service`, `/etc/filebrowser/config.yaml`, and the Nginx site configuration with the declared files. The ladder backs up replaced files and reloads systemd after the file step. It leaves `/etc/filebrowser/filebrowser.sqlite` and the files under `/mnt/nas` untouched.
