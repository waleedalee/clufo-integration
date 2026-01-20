=== Clufo Integration ===
Contributors: clufo
Tags: clufo, integration, api, jwt
Requires at least: 5.0
Tested up to: 6.4
Stable tag: 1.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Integration plugin for Clufo club management system. Stores Clufo JWT tokens and provides REST API endpoints.

== Description ==

Clufo Integration is a WordPress plugin that enables seamless integration between your WordPress website and the Clufo club management system.

== Features ==

* Secure storage of Clufo JWT tokens
* REST API endpoints for token management
* Admin settings page for connection status
* Manual token entry option
* Multi-tenant support

== Installation ==

1. Upload the plugin files to the `/wp-content/plugins/clufo-integration` directory, or install the plugin through the WordPress plugins screen directly.
2. Activate the plugin through the 'Plugins' screen in WordPress.
3. Go to Settings > Clufo Integration to configure the plugin.
4. Use the REST API endpoints or manual token entry to store your Clufo JWT token.

== REST API Endpoints ==

* `POST /wp-json/clufo/v1/store-token` - Store Clufo JWT token
* `GET /wp-json/clufo/v1/get-token` - Get stored token (masked)
* `POST /wp-json/clufo/v1/verify-token` - Verify token validity
* `GET /wp-json/clufo/v1/status` - Get connection status

All endpoints require WordPress authentication (Application Password or logged in user) and manage_options capability.

== Changelog ==

= 1.0.0 =
* Initial release
* Token storage functionality
* REST API endpoints
* Admin settings page

== Upgrade Notice ==

= 1.0.0 =
Initial release of Clufo Integration plugin.

