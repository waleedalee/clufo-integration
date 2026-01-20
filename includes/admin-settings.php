<?php
/**
 * Admin Settings Page
 * Provides WordPress admin interface for Clufo integration settings
 */

if (!defined('ABSPATH')) {
    exit;
}

class Clufo_Admin_Settings {
    
    public function __construct() {
        add_action('admin_menu', array($this, 'add_settings_page'));
        add_action('admin_init', array($this, 'register_settings'));
    }
    
    /**
     * Add settings page to WordPress admin menu
     */
    public function add_settings_page() {
        add_options_page(
            'Clufo Integration Settings',
            'Clufo Integration',
            'manage_options',
            'clufo-integration',
            array($this, 'render_settings_page')
        );
    }
    
    /**
     * Register settings
     */
    public function register_settings() {
        register_setting('clufo_settings', 'clufo_token', array(
            'type' => 'string',
            'sanitize_callback' => 'sanitize_text_field',
            'default' => ''
        ));
        register_setting('clufo_settings', 'clufo_api_url', array(
            'type' => 'string',
            'sanitize_callback' => 'esc_url_raw',
            'default' => ''
        ));
        register_setting('clufo_settings', 'clufo_connected', array(
            'type' => 'boolean',
            'sanitize_callback' => 'rest_sanitize_boolean',
            'default' => false
        ));
    }
    
    /**
     * Render settings page
     */
    public function render_settings_page() {
        if (!current_user_can('manage_options')) {
            return;
        }
        
        // Get current settings
        $token = get_option('clufo_token', '');
        $api_url = get_option('clufo_api_url', '');
        $connected = get_option('clufo_connected', false);
        
        // Debug: Log current settings
        error_log('Clufo Admin Settings: Token exists: ' . (!empty($token) ? 'Yes (' . strlen($token) . ' chars)' : 'No'));
        error_log('Clufo Admin Settings: API URL: ' . ($api_url ? $api_url : 'Not set'));
        error_log('Clufo Admin Settings: Connected: ' . ($connected ? 'Yes' : 'No'));
        
        // Get REST API base URL
        $rest_url = rest_url('clufo/v1/');
        $site_url = home_url();
        
        // Get registered REST API routes
        $rest_routes = $this->get_rest_routes();
        
        ?>
        <div class="wrap">
            <h1><?php echo esc_html(get_admin_page_title()); ?></h1>
            
            <div class="clufo-settings-container" style="max-width: 1200px;">
                
                <!-- Connectivity Status -->
                <div class="clufo-status-card" style="background: #fff; border: 1px solid #ccd0d4; box-shadow: 0 1px 1px rgba(0,0,0,.04); padding: 20px; margin: 20px 0;">
                    <h2 style="margin-top: 0;">Connection Status</h2>
                    
                    <table class="form-table" role="presentation">
                        <tbody>
                            <tr>
                                <th scope="row">Status</th>
                                <td>
                                    <?php if ($connected && !empty($token)): ?>
                                        <span style="color: #00a32a; font-weight: bold;">✓ Connected</span>
                                    <?php else: ?>
                                        <span style="color: #d63638; font-weight: bold;">✗ Not Connected</span>
                                    <?php endif; ?>
                                </td>
                            </tr>
                            <tr>
                                <th scope="row">Token Status</th>
                                <td>
                                    <?php if (!empty($token)): ?>
                                        <span style="color: #00a32a;">✓ Token Present</span>
                                        <p class="description" style="margin-top: 5px;">
                                            Token: <code style="font-size: 11px;"><?php echo esc_html(substr($token, 0, 20)) . '...' . esc_html(substr($token, -10)); ?></code>
                                        </p>
                                    <?php else: ?>
                                        <span style="color: #d63638;">✗ No Token</span>
                                        <p class="description" style="margin-top: 5px;">
                                            Token will be automatically saved when connection is completed.
                                        </p>
                                    <?php endif; ?>
                                </td>
                            </tr>
                            <tr>
                                <th scope="row">Clufo API URL</th>
                                <td>
                                    <?php if (!empty($api_url)): ?>
                                        <code><?php echo esc_html($api_url); ?></code>
                                    <?php else: ?>
                                        <span style="color: #d63638;">Not set</span>
                                    <?php endif; ?>
                                </td>
                            </tr>
                            <tr>
                                <th scope="row">WordPress Site URL</th>
                                <td>
                                    <code><?php echo esc_html($site_url); ?></code>
                                </td>
                            </tr>
                        </tbody>
                    </table>
                </div>
                
                <!-- REST API Information -->
                <div class="clufo-api-card" style="background: #fff; border: 1px solid #ccd0d4; box-shadow: 0 1px 1px rgba(0,0,0,.04); padding: 20px; margin: 20px 0;">
                    <h2 style="margin-top: 0;">REST API Endpoints</h2>
                    
                    <table class="form-table" role="presentation">
                        <tbody>
                            <tr>
                                <th scope="row">REST API Base URL</th>
                                <td>
                                    <code><?php echo esc_html($rest_url); ?></code>
                                    <button type="button" class="button button-small" onclick="navigator.clipboard.writeText('<?php echo esc_js($rest_url); ?>'); alert('Copied to clipboard!');" style="margin-left: 10px;">
                                        Copy
                                    </button>
                                </td>
                            </tr>
                        </tbody>
                    </table>
                    
                    <h3 style="margin-top: 30px;">Available Endpoints</h3>
                    <table class="widefat" style="margin-top: 10px;">
                        <thead>
                            <tr>
                                <th style="width: 30%;">Endpoint</th>
                                <th style="width: 15%;">Method</th>
                                <th style="width: 55%;">Description</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($rest_routes as $route): ?>
                                <tr>
                                    <td>
                                        <code><?php echo esc_html($route['endpoint']); ?></code>
                                        <button type="button" class="button button-small" onclick="navigator.clipboard.writeText('<?php echo esc_js($route['full_url']); ?>'); alert('Copied!');" style="margin-left: 5px; font-size: 11px;">
                                            Copy URL
                                        </button>
                                    </td>
                                    <td>
                                        <strong><?php echo esc_html($route['method']); ?></strong>
                                    </td>
                                    <td>
                                        <?php echo esc_html($route['description']); ?>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
                
                <!-- Connection Instructions -->
                <div class="clufo-instructions-card" style="background: #fff; border: 1px solid #ccd0d4; box-shadow: 0 1px 1px rgba(0,0,0,.04); padding: 20px; margin: 20px 0;">
                    <h2 style="margin-top: 0;">Connection Instructions</h2>
                    
                    <div style="background: #f0f6fc; border-left: 4px solid #2271b1; padding: 12px; margin: 15px 0;">
                        <h3 style="margin-top: 0;">How to Connect</h3>
                        <ol style="margin-left: 20px;">
                            <li>Go to your Clufo dashboard</li>
                            <li>Navigate to Settings → Connect WordPress</li>
                            <li>Enter your WordPress site URL</li>
                            <li>Click "Continue" and login to WordPress when prompted</li>
                            <li>The connection will be completed automatically and the token will be saved</li>
                        </ol>
                    </div>
                    
                    <?php if (!$connected || empty($token)): ?>
                        <div style="background: #fff3cd; border-left: 4px solid #dba617; padding: 12px; margin: 15px 0;">
                            <strong>⚠ Waiting for Connection</strong>
                            <p style="margin: 5px 0 0 0;">
                                The plugin is ready to receive connection. Please complete the connection process from your Clufo dashboard.
                            </p>
                        </div>
                    <?php endif; ?>
                </div>
                
                <!-- Manual Token Entry (Optional) -->
                <div class="clufo-manual-card" style="background: #fff; border: 1px solid #ccd0d4; box-shadow: 0 1px 1px rgba(0,0,0,.04); padding: 20px; margin: 20px 0;">
                    <h2 style="margin-top: 0;">Manual Configuration</h2>
                    <p class="description">
                        If you have a Clufo JWT token, you can enter it manually below. This is usually not necessary as the token is saved automatically during connection.
                    </p>
                    
                    <form method="post" action="options.php">
                        <?php settings_fields('clufo_settings'); ?>
                        
                        <table class="form-table" role="presentation">
                            <tbody>
                                <tr>
                                    <th scope="row">
                                        <label for="clufo_token">Clufo JWT Token</label>
                                    </th>
                                    <td>
                                        <input type="text" 
                                               id="clufo_token" 
                                               name="clufo_token" 
                                               value="<?php echo esc_attr($token); ?>" 
                                               class="regular-text code"
                                               placeholder="Enter JWT token here">
                                        <p class="description">
                                            The JWT token provided by Clufo for API authentication.
                                        </p>
                                    </td>
                                </tr>
                                <tr>
                                    <th scope="row">
                                        <label for="clufo_api_url">Clufo API URL</label>
                                    </th>
                                    <td>
                                        <input type="url" 
                                               id="clufo_api_url" 
                                               name="clufo_api_url" 
                                               value="<?php echo esc_attr($api_url); ?>" 
                                               class="regular-text"
                                               placeholder="https://api.clufo.ch">
                                        <p class="description">
                                            The base URL of your Clufo API instance.
                                        </p>
                                    </td>
                                </tr>
                            </tbody>
                        </table>
                        
                        <?php submit_button('Save Settings'); ?>
                    </form>
                </div>
                
            </div>
        </div>
        
        <style>
            .clufo-settings-container h2 {
                border-bottom: 1px solid #ddd;
                padding-bottom: 10px;
            }
            .clufo-settings-container code {
                background: #f5f5f5;
                padding: 2px 6px;
                border-radius: 3px;
                font-size: 13px;
            }
            .clufo-settings-container table.widefat {
                border-collapse: collapse;
            }
            .clufo-settings-container table.widefat th,
            .clufo-settings-container table.widefat td {
                padding: 10px;
                border-bottom: 1px solid #ddd;
            }
            .clufo-settings-container table.widefat th {
                background: #f9f9f9;
                font-weight: 600;
            }
        </style>
        <?php
    }
    
    /**
     * Get list of registered REST API routes
     */
    private function get_rest_routes() {
        $rest_url = rest_url('clufo/v1/');
        $site_url = home_url();
        
        $routes = array(
            array(
                'endpoint' => '/clufo/v1/complete-connection',
                'method' => 'POST',
                'description' => 'Complete WordPress connection. Called by JavaScript after user login. Requires user to be logged in.',
                'full_url' => $rest_url . 'complete-connection'
            ),
            array(
                'endpoint' => '/clufo/v1/store-token',
                'method' => 'POST',
                'description' => 'Store Clufo JWT token in WordPress. Can be called by Clufo backend or logged-in WordPress users. Accepts Basic Auth or WordPress nonce authentication.',
                'full_url' => $rest_url . 'store-token'
            )
        );
        
        return $routes;
    }
}

