# Piwigo

Harmonia maintains the Piwigo PHP-FPM pool, its PHP configuration, the shared `php-fpm.service`, and the Nginx site for `photos.home.arpa`. The ladder backs up replaced files, validates the PHP-FPM configuration when changing the module's PHP configuration link, and reloads systemd after the file steps.

The live `database.inc.php`, database state, and gallery contents under `/mnt/nas/photos` remain outside this module.
