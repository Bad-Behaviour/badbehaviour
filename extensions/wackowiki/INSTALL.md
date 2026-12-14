# WackoWiki Installation

WackoWiki doesn't use a shim file — the integration is inlined directly
into your `index.php`. This keeps the entry point transparent and lets
you see exactly what runs on every request.

## Install

MySQL/MariaDB, SQLite and PostgreSQL are handled directly by
`WackoWikiAdapter`; no separate PostgreSQL adapter is needed. The **entire
Bad Behaviour 3.0 codebase is experimental**, still in development and not
production-ready. Its final release is likely at least 12 months away, and
PostgreSQL support is part of that larger experimental 3.0 codebase.

After `composer require bad-behaviour/badbehaviour`, edit `index.php`
and add the following block immediately after `$db = new Settings();`:

```php
use BadBehaviour\Core\BadBehaviour;
use BadBehaviour\Adapter\WackoWikiAdapter;

if ($db->ext_bad_behaviour)
{
    $adapter = new WackoWikiAdapter($db);
    $bb = BadBehaviour::with_adapter($adapter);

    $result = $bb->run();

    if ($result->is_actionable())
    {
        $bb->handle_result($result);
    }
}
```

## Configuration

WackoWiki's `CONFIG_DIR` constant (typically `path/to/wacko/config/`)
must contain `bb_config.php`. Copy the example:

```bash
cp vendor/bad-behaviour/badbehaviour/config/bb_config.example.php \
   /path/to/wacko/config/bb_config.php
chmod 600 /path/to/wacko/config/bb_config.php
```

The extension is enabled via WackoWiki's admin panel: set
`ext_bad_behaviour = 1` in `config.php`. The `if ($db->ext_bad_behaviour)`
gate above is the runtime check.