<?php
/**
 * Plugin Name: Clufo Integration
 * Plugin URI: https://clufo.ch
 * Description: Integration plugin for Clufo club management system. Stores Clufo JWT tokens and provides REST API endpoints.
 * Version: 1.0.0
 * Author: Clufo
 * Author URI: https://clufo.ch
 * License: GPL v2 or later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: clufo-integration
 */

// Exit if accessed directly
if (!defined('ABSPATH')) {
    exit;
}

// Define plugin constants
define('CLUFO_PLUGIN_VERSION', '1.0.0');
define('CLUFO_PLUGIN_DIR', plugin_dir_path(__FILE__));
define('CLUFO_PLUGIN_URL', plugin_dir_url(__FILE__));
define('CLUFO_PLUGIN_BASENAME', plugin_basename(__FILE__));

// Include required files
require_once CLUFO_PLUGIN_DIR . 'includes/connection-handler.php';
require_once CLUFO_PLUGIN_DIR . 'includes/member-webhook.php';
require_once CLUFO_PLUGIN_DIR . 'includes/my-calendar-rest.php';
require_once CLUFO_PLUGIN_DIR . 'includes/wp-v2-proxy.php';

// Include settings page if it exists (optional)
// Check for both possible file names
$settings_file = CLUFO_PLUGIN_DIR . 'includes/admin-settings.php';
if (!file_exists($settings_file)) {
    $settings_file = CLUFO_PLUGIN_DIR . 'includes/settings.php';
}
if (file_exists($settings_file)) {
    require_once $settings_file;
}

/**
 * Main plugin class
 */
class Clufo_Integration {
    
    private static $instance = null;
    private $settings = null;
    
    public static function get_instance() {
        if (null === self::$instance) {
            self::$instance = new self();
        }
        return self::$instance;
    }
    
    private function __construct() {
        $this->init();
    }
    
    private function init() {
        register_activation_hook(__FILE__, array($this, 'activate'));
        register_deactivation_hook(__FILE__, array($this, 'deactivate'));

        // Ensure Application Passwords are available for API usage
        add_filter('wp_is_application_passwords_available', '__return_true');
        add_filter('application_password_is_api_request', '__return_true');
        
        // Initialize connection handler
        new Clufo_Connection_Handler();
        
        // Initialize settings page if class exists
        // This will add the settings page to WordPress admin menu
        // Check for both possible class names
        if (class_exists('Clufo_Admin_Settings')) {
            try {
                $this->settings = new Clufo_Admin_Settings();
            } catch (Exception $e) {
                error_log('Clufo Integration: Error initializing settings: ' . $e->getMessage());
            }
        } elseif (class_exists('Clufo_Settings')) {
            try {
                $this->settings = new Clufo_Settings();
            } catch (Exception $e) {
                error_log('Clufo Integration: Error initializing settings: ' . $e->getMessage());
            }
        } else {
            // Debug: Log if class doesn't exist
            error_log('Clufo Integration: Settings class not found. Settings page will not be available.');
        }
    }
    
    public function activate() {
        // Initialize options if they don't exist
        if (get_option('clufo_token') === false) {
            add_option('clufo_token', '');
        }
        if (get_option('clufo_connected') === false) {
            add_option('clufo_connected', false);
        }
        if (get_option('clufo_api_url') === false) {
            add_option('clufo_api_url', '');
        }
        if (get_option('clufo_wp_admin_user_id') === false) {
            add_option('clufo_wp_admin_user_id', 0);
        }
        // Flush rewrite rules to ensure REST API routes are registered
        flush_rewrite_rules();
        error_log('Clufo Integration: Plugin activated - options initialized');
    }
    
    public function deactivate() {
        $token = get_option('clufo_token', '');
        $api_url = get_option('clufo_api_url', '');
        $connected = get_option('clufo_connected', false);

        if (!empty($token) && !empty($api_url) && $connected) {
            $endpoint = rtrim($api_url, '/') . '/api/club/wordpress/disconnect';
            $response = wp_remote_post($endpoint, array(
                'headers' => array(
                    'Authorization' => 'Bearer ' . $token,
                    'Content-Type' => 'application/json',
                ),
                'body' => wp_json_encode(array()),
                'timeout' => 15,
            ));

            if (is_wp_error($response)) {
                error_log('Clufo Integration: Failed to notify backend on deactivation - ' . $response->get_error_message());
            } else {
                error_log('Clufo Integration: Backend disconnect response ' . wp_remote_retrieve_response_code($response));
            }
        } else {
            error_log('Clufo Integration: Deactivation skip backend disconnect (missing token/api_url or not connected)');
        }

        // Clear all Clufo options when plugin is deactivated
        delete_option('clufo_token');
        delete_option('clufo_connected');
        delete_option('clufo_api_url');
        
        // Also clear any transients
        global $wpdb;
        $wpdb->query("DELETE FROM {$wpdb->options} WHERE option_name LIKE '_transient_clufo_%'");
        $wpdb->query("DELETE FROM {$wpdb->options} WHERE option_name LIKE '_transient_timeout_clufo_%'");
        
        // Flush rewrite rules
        flush_rewrite_rules();
        
        error_log('Clufo Integration: Plugin deactivated - all options and transients cleared');
    }
}

function clufo_integration_init() {
    return Clufo_Integration::get_instance();
}

clufo_integration_init();
