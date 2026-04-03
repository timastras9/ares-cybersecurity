<?php
// Extra security constants for wp-config.php
// These get appended during WordPress setup

define('DISALLOW_FILE_EDIT', true);
define('DISALLOW_FILE_MODS', false);  // Allow plugin installs but not file editing
define('WP_AUTO_UPDATE_CORE', true);
define('FORCE_SSL_ADMIN', false);  // No SSL in Docker
define('WP_DEBUG', false);
define('WP_DEBUG_LOG', false);
define('WP_DEBUG_DISPLAY', false);
