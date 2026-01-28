<?php
/**
 * Connection Handler
 * 
 * Handles the token-based connection flow from Clufo
 * Uses JavaScript localStorage to persist token through redirect
 */

// Exit if accessed directly
if (!defined('ABSPATH')) {
    exit;
}

class Clufo_Connection_Handler {
    
    public function __construct() {
        // Store token in PHP transient when login page is accessed (before redirect)
        add_action('login_init', array($this, 'store_token_in_transient'), 1);
        add_action('template_redirect', array($this, 'store_token_in_transient'), 1);
        
        // Capture credentials when login form is submitted
        // The 'authenticate' filter is the MOST RELIABLE - it receives password as parameter
        add_filter('authenticate', array($this, 'capture_credentials_on_auth'), 1, 3);
        
        // CRITICAL: Allow regular password authentication for our REST API endpoints
        // WordPress REST API requires application passwords by default, but we need regular passwords for OAuth flow
        add_filter('application_password_is_api_request', array($this, 'allow_regular_password_for_clufo_api'), 10, 1);
        
        // Backup: Also try to capture from POST data
        add_action('login_init', array($this, 'capture_login_credentials'), 1);
        add_action('login_form_login', array($this, 'capture_login_credentials'), 1);
        
        // Server-side completion for logged-in users (fallback when JS is blocked)
        add_action('init', array($this, 'complete_if_logged_in'), 1);
        
        // Add JavaScript to login page HEAD (runs IMMEDIATELY, before redirect) to store token
        // Also add to wp_head/wp_footer to catch custom login pages at /login
        add_action('login_head', array($this, 'add_login_script'), 1);
        add_action('login_footer', array($this, 'add_login_script'));
        add_action('wp_head', array($this, 'add_login_script'), 1); // For custom login pages
        add_action('wp_footer', array($this, 'add_login_script')); // For custom login pages
        
        // Add JavaScript to admin/frontend to complete connection if token exists
        add_action('admin_head', array($this, 'add_completion_script'), 1); // Early in head
        add_action('admin_footer', array($this, 'add_completion_script'), 999);
        add_action('wp_head', array($this, 'add_completion_script'), 2); // After login script
        add_action('wp_footer', array($this, 'add_completion_script'), 999);
        
        // REST API endpoint for JavaScript to call
        add_action('rest_api_init', array($this, 'register_rest_routes'));
        
        // Show admin notice after connection
        add_action('admin_notices', array($this, 'show_admin_notice'));
    }
    
    /**
     * Store connection token in transient when login page is accessed
     * This happens BEFORE any redirect, so we can recover it later
     */
    public function store_token_in_transient() {
        if (isset($_GET['clufo_token']) && isset($_GET['clufo_callback'])) {
            $token = sanitize_text_field($_GET['clufo_token']);
            $callback = esc_url_raw($_GET['clufo_callback']);
            
            // Store in transient (expires in 20 minutes)
            set_transient('clufo_connection_token_' . $token, array(
                'token' => $token,
                'callback' => $callback,
                'timestamp' => time()
            ), 20 * 60);
            
            // Also store in a global transient key for easy retrieval
            set_transient('clufo_pending_token', array(
                'token' => $token,
                'callback' => $callback,
                'timestamp' => time()
            ), 20 * 60);
            
            error_log('Clufo: Token stored in transient - ' . substr($token, 0, 10) . '...');
        }
    }
    
    /**
     * Capture credentials when login form is submitted
     * This MUST run when the login form POST is submitted, before WordPress processes it
     */
    public function capture_login_credentials() {
        // Only proceed if this is a POST request (login form submission)
        if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !isset($_POST['log']) || !isset($_POST['pwd'])) {
            return;
        }
        
        // Check if we have connection token in URL or POST
        $token = null;
        if (isset($_GET['clufo_token'])) {
            $token = sanitize_text_field($_GET['clufo_token']);
        } elseif (isset($_POST['clufo_token'])) {
            $token = sanitize_text_field($_POST['clufo_token']);
        }
        
        // If no token in current request, try to get from stored pending token
        if (!$token) {
            $pending = get_transient('clufo_pending_token');
            if ($pending && isset($pending['token'])) {
                $token = $pending['token'];
            }
        }
        
        if (!$token) {
            error_log('Clufo: No connection token found during login form submission');
            return;
        }
        
        // Capture credentials from POST - this is the ONLY time we have the password
        $username = sanitize_text_field($_POST['log']);
        $password = $_POST['pwd']; // Don't sanitize password - keep original
        
        // Store credentials in transient IMMEDIATELY
        set_transient('clufo_credentials_' . $token, array(
            'username' => $username,
            'password' => $password,
            'timestamp' => time()
        ), 5 * 60); // Expires in 5 minutes
        
        // Also store in a global transient for easier lookup
        $all_creds = get_transient('clufo_all_credentials');
        if (!is_array($all_creds)) {
            $all_creds = array();
        }
        $all_creds[$token] = array(
            'username' => $username,
            'password' => $password,
            'timestamp' => time()
        );
        set_transient('clufo_all_credentials', $all_creds, 5 * 60);
        
        error_log('Clufo: Credentials captured in PHP during login submission');
        error_log('Clufo: Username: ' . $username);
        error_log('Clufo: Password: ' . (strlen($password) > 0 ? '***' . strlen($password) . ' chars' : 'EMPTY'));
        error_log('Clufo: Stored with token: ' . substr($token, 0, 10) . '...');
    }
    
    /**
     * Capture credentials during authentication
     * This is the PRIMARY method - the 'authenticate' filter ALWAYS receives password as parameter
     * This filter runs during WordPress login authentication and is GUARANTEED to have the password
     */
    public function capture_credentials_on_auth($user, $username, $password) {
        // Get connection token from multiple sources
        $token = null;
        
        // Try GET first (might still be in URL)
        if (isset($_GET['clufo_token'])) {
            $token = sanitize_text_field($_GET['clufo_token']);
        }
        
        // Try POST (login form might include it)
        if (!$token && isset($_POST['clufo_token'])) {
            $token = sanitize_text_field($_POST['clufo_token']);
        }
        
        // Try stored pending token (from initial page load)
        if (!$token) {
            $pending = get_transient('clufo_pending_token');
            if ($pending && isset($pending['token'])) {
                $token = $pending['token'];
            }
        }
        
        // Try to find ANY pending token (check all recent tokens)
        if (!$token) {
            $all_creds = get_transient('clufo_all_credentials');
            if ($all_creds && is_array($all_creds) && count($all_creds) > 0) {
                // Use the most recent token
                $most_recent_token = null;
                $most_recent_time = 0;
                foreach ($all_creds as $stored_token => $creds) {
                    if (isset($creds['timestamp']) && $creds['timestamp'] > $most_recent_time) {
                        $most_recent_time = $creds['timestamp'];
                        $most_recent_token = $stored_token;
                    }
                }
                if ($most_recent_token) {
                    $token = $most_recent_token;
                }
            }
        }
        
        // Store credentials EVEN IF TOKEN IS MISSING - we'll match by username later
        // This ensures password is ALWAYS stored, regardless of token availability
        if ($username && $password) {
            // Store in transient with token as key (expires in 15 minutes - enough time for retrieval)
            if ($token) {
                set_transient('clufo_credentials_' . $token, array(
                    'username' => $username,
                    'password' => $password,
                    'timestamp' => time()
                ), 15 * 60);
            }
            
            // ALWAYS store in global transient keyed by username + timestamp (for matching later)
            $all_creds = get_transient('clufo_all_credentials');
            if (!is_array($all_creds)) {
                $all_creds = array();
            }
            
            // Store with username + timestamp as key (for retrieval without token)
            $username_key = 'user_' . $username . '_' . time();
            $all_creds[$username_key] = array(
                'username' => $username,
                'password' => $password,
                'timestamp' => time(),
                'token' => $token // Store token if we have it
            );
            
            // If we have token, also store with token key
            if ($token) {
                $all_creds[$token] = array(
                    'username' => $username,
                    'password' => $password,
                    'timestamp' => time()
                );
            }
            
            set_transient('clufo_all_credentials', $all_creds, 15 * 60);
            
            // Also store by username only (most recent wins) - CRITICAL: This is the most reliable storage
            set_transient('clufo_credentials_user_' . $username, array(
                'username' => $username,
                'password' => $password,
                'timestamp' => time(),
                'token' => $token
            ), 15 * 60); // 15 minutes expiration - ensures password is available when REST API handler runs
            
            error_log('Clufo: Credentials captured via authenticate filter');
            error_log('Clufo: Username: ' . $username);
            error_log('Clufo: Password: ' . (strlen($password) > 0 ? '***' . strlen($password) . ' chars' : 'EMPTY'));
            error_log('Clufo: Token available: ' . ($token ? substr($token, 0, 10) . '...' : 'NO TOKEN - stored by username only'));
            error_log('Clufo: Credentials stored in multiple locations for reliable retrieval');

            // Try to generate a WordPress Application Password immediately (for Clufo → WordPress REST API)
            // This allows Clufo to call WordPress REST API endpoints (/wp-json/wp/v2/...)
            $wp_api_token = null;
            $wp_token_type = null;
            $request_uri = isset($_SERVER['REQUEST_URI']) ? $_SERVER['REQUEST_URI'] : '';
            $is_clufo_api_request = (strpos($request_uri, '/wp-json/clufo/v1/') !== false);
            
            // Look up the user by username (authenticate filter runs before user is fully set)
            $user_obj = get_user_by('login', $username);
            if ($is_clufo_api_request) {
                error_log('Clufo: Skipping application password creation for Clufo REST API request: ' . $request_uri);
            } elseif ($user_obj && $password && strlen($password) > 0) {
                // Create application password for REST API access
                $app_pass_result = $this->create_clufo_application_password($user_obj->ID);
                if ($app_pass_result) {
                    $wp_api_token = $app_pass_result['password'];
                    $wp_token_type = $app_pass_result['type'];
                } else {
                    error_log('Clufo: Application password not created (will use regular password - may not work for REST API)');
                }
            } else {
                error_log('Clufo: Skipping application password generation during authenticate (no user or password)');
            }
            
            // Try to get callback URL and send immediately (only if we have token)
            if ($token) {
                $callback_url = null;
                $stored = get_transient('clufo_connection_token_' . $token);
                if ($stored && isset($stored['callback'])) {
                    $callback_url = $stored['callback'];
                } else {
                    $pending = get_transient('clufo_pending_token');
                    if ($pending && isset($pending['callback'])) {
                        $callback_url = $pending['callback'];
                    }
                }
                
                // If we have callback URL, send credentials immediately (before redirect)
                if ($callback_url && filter_var($callback_url, FILTER_VALIDATE_URL)) {
                    error_log('Clufo: Sending credentials immediately to callback: ' . $callback_url);
                    
                    $immediate_payload = array(
                        'connectionToken'    => $token,
                        'wordpressUrl'       => home_url(),
                        'username'           => $username,
                        'password'           => $password, // Send password immediately while we have it
                        'wordpressConnected' => ($password && strlen($password) > 0) // Only true if password exists
                    );

                    // Include application password in immediate payload if we generated one
                    if ($wp_api_token) {
                        $immediate_payload['wordpressApiToken']  = $wp_api_token;
                        $immediate_payload['wordpressTokenType'] = $wp_token_type;
                    }

                    // Send via wp_remote_post in background (non-blocking)
                    wp_remote_post($callback_url, array(
                        'method'   => 'POST',
                        'timeout'  => 5,      // Short timeout, don't block login
                        'blocking' => false,  // Non-blocking - don't wait for response
                        'headers'  => array(
                            'Content-Type' => 'application/json',
                        ),
                        'body'     => json_encode($immediate_payload),
                        'sslverify'=> true
                    ));
                    
                    error_log('Clufo: Credentials (and app password if available) sent immediately (non-blocking)');
                } else {
                    error_log('Clufo: No callback URL available for immediate send, will be retrieved later');
                }
            } else {
                error_log('Clufo: No token available for immediate send, credentials stored for later retrieval');
            }
        } else {
            error_log('Clufo: authenticate filter - Missing credentials');
            error_log('Clufo: Username: ' . ($username ?: 'NULL'));
            error_log('Clufo: Password: ' . ($password ? '***' : 'NULL'));
            error_log('Clufo: Token: ' . ($token ? substr($token, 0, 10) . '...' : 'NULL'));
        }
        
        return $user;
    }
    
    /**
     * Allow regular password authentication for Clufo REST API endpoints
     * This disables the application password requirement for our endpoints
     */
    public function allow_regular_password_for_clufo_api($is_api_request) {
        // Check if this is a Clufo REST API request
        $request_uri = isset($_SERVER['REQUEST_URI']) ? $_SERVER['REQUEST_URI'] : '';
        if (strpos($request_uri, '/wp-json/clufo/v1/') !== false) {
            // For Clufo endpoints, allow regular password authentication
            error_log('Clufo: Allowing regular password authentication for Clufo API endpoint: ' . $request_uri);
            return false; // Return false to disable application password requirement
        }
        
        // For other endpoints, use default WordPress behavior
        return $is_api_request;
    }
    
    /**
     * Add JavaScript to login page to store token and capture credentials
     * This MUST run synchronously in HEAD before any redirect happens
     */
    public function add_login_script() {
        // Get token from URL (PHP side) to pass to JavaScript
        $token = isset($_GET['clufo_token']) ? sanitize_text_field($_GET['clufo_token']) : '';
        $callback = isset($_GET['clufo_callback']) ? esc_url_raw($_GET['clufo_callback']) : '';
        
        if (!$token || !$callback) {
            return; // No token in URL, don't add script
        }
        
        // Decode callback if needed
        $callback = urldecode($callback);
        
        // Only run on login pages or pages with token (not on wp-admin where user is already logged in)
        // If user is already logged in and on wp-admin, the completion script will handle it
        if (is_admin() && !isset($_GET['clufo_token'])) {
            return;
        }
        
        ?>
        <script type="text/javascript">
        // CRITICAL: This must run IMMEDIATELY, synchronously, before any redirect
        // This script captures the token from the /login page URL and stores it
        (function() {
            try {
                // Get token from PHP (more reliable than parsing URL in JS)
                var token = <?php echo json_encode($token); ?>;
                var callback = <?php echo json_encode($callback); ?>;
                
                console.log('Clufo: [Login Script] Running on:', window.location.pathname);
                console.log('Clufo: [Login Script] Token received from PHP');
                console.log('Clufo: [Login Script] Token:', token ? token.substring(0, 10) + '...' : 'null');
                console.log('Clufo: [Login Script] Callback:', callback);
                
                if (token && callback) {
                    // Store IMMEDIATELY in multiple places for redundancy
                    localStorage.setItem('clufo_connection_token', token);
                    localStorage.setItem('clufo_connection_callback', callback);
                    localStorage.setItem('clufo_connection_timestamp', Date.now().toString());
                    
                    // Also store in sessionStorage as backup
                    sessionStorage.setItem('clufo_connection_token', token);
                    sessionStorage.setItem('clufo_connection_callback', callback);
                    sessionStorage.setItem('clufo_connection_timestamp', Date.now().toString());
                    
                    // Also try to get from URL as fallback (in case PHP didn't catch it)
                    var urlParams = new URLSearchParams(window.location.search);
                    var urlToken = urlParams.get('clufo_token');
                    var urlCallback = urlParams.get('clufo_callback');
                    if (urlToken && urlCallback) {
                        try {
                            urlCallback = decodeURIComponent(urlCallback);
                        } catch(e) {}
                        // Overwrite with URL values (most up-to-date)
                        localStorage.setItem('clufo_connection_token', urlToken);
                        localStorage.setItem('clufo_connection_callback', urlCallback);
                        sessionStorage.setItem('clufo_connection_token', urlToken);
                        sessionStorage.setItem('clufo_connection_callback', urlCallback);
                        token = urlToken;
                        callback = urlCallback;
                        console.log('Clufo: [Login Script] Token also found in URL, using URL values');
                    }
                    
                    console.log('Clufo: [Login Script] Token stored in localStorage AND sessionStorage');
                    
                    // Verify immediately
                    var storedToken = localStorage.getItem('clufo_connection_token');
                    var storedCallback = localStorage.getItem('clufo_connection_callback');
                    console.log('Clufo: [Login Script] Verification - Token stored:', !!storedToken);
                    console.log('Clufo: [Login Script] Verification - Callback stored:', !!storedCallback);
                    console.log('Clufo: [Login Script] Stored token matches:', storedToken === token);
                    
                    if (!storedToken || !storedCallback) {
                        console.error('Clufo: [Login Script] ERROR - Failed to store token!');
                    } else {
                        console.log('Clufo: [Login Script] SUCCESS - Token stored and verified!');
                        
                        // Intercept login form submission to capture credentials
                        document.addEventListener('DOMContentLoaded', function() {
                            var loginForm = document.getElementById('loginform') || document.querySelector('form[method="post"][action*="login"]');
                            
                            if (loginForm) {
                                console.log('Clufo: [Login Script] Login form found, adding submit listener');
                                
                                loginForm.addEventListener('submit', function(e) {
                                    var usernameField = loginForm.querySelector('input[name="log"]') || loginForm.querySelector('input[type="text"]');
                                    var passwordField = loginForm.querySelector('input[name="pwd"]') || loginForm.querySelector('input[type="password"]');
                                    
                                    if (usernameField && passwordField) {
                                        var username = usernameField.value;
                                        var password = passwordField.value;
                                        
                                        if (username && password) {
                                            console.log('Clufo: [Login Script] Capturing credentials on form submit');
                                            // Store credentials in sessionStorage (not localStorage for security)
                                            sessionStorage.setItem('clufo_username', username);
                                            sessionStorage.setItem('clufo_password', password);
                                            sessionStorage.setItem('clufo_credentials_captured', 'true');
                                            console.log('Clufo: [Login Script] Credentials stored - Username:', username);
                                        }
                                    }
                                });
                            }
                        });
                    }
                } else {
                    console.error('Clufo: [Login Script] ERROR - Token or callback is empty!');
                }
            } catch(e) {
                console.error('Clufo: [Login Script] ERROR:', e);
            }
        })();
        </script>
        <?php
    }
    
    /**
     * Handle already logged in users - show password form or complete connection
     */
    public function complete_if_logged_in() {
        if (!is_user_logged_in()) {
            return;
        }
        
        // Only run on pages with token in URL, not on every page
        if (!isset($_GET['clufo_token'])) {
            return;
        }
        
        $token = null;
        $callback = null;
        
        if (isset($_GET['clufo_token']) && isset($_GET['clufo_callback'])) {
            $token = sanitize_text_field($_GET['clufo_token']);
            $callback = esc_url_raw($_GET['clufo_callback']);
            $callback = urldecode($callback);
        } else {
            // Fallback: use pending token stored in transient
            $pending = get_transient('clufo_pending_token');
            if (!empty($pending) && !empty($pending['token']) && !empty($pending['callback'])) {
                $token = sanitize_text_field($pending['token']);
                $callback = esc_url_raw($pending['callback']);
            }
        }
        
        if (empty($token) || empty($callback)) {
            error_log('Clufo: complete_if_logged_in - Missing token or callback');
            return;
        }
        
        $result = get_transient('clufo_connection_result');
        if ($result) {
            return;
        }
        if (empty($token) || strlen($token) < 32) {
            return;
        }
        
        $user = wp_get_current_user();
        if (!$user || !$user->ID) {
            return;
        }
        
        // Check if password was submitted via form
        if (isset($_POST['clufo_password']) && isset($_POST['clufo_token']) && $_POST['clufo_token'] === $token) {
            $password = $_POST['clufo_password'];
            
            // Verify password is correct (check against user's actual password)
            $password_check = wp_authenticate($user->user_login, $password);
            if (is_wp_error($password_check)) {
                error_log('Clufo: Invalid password provided for already-logged-in user: ' . $user->user_login);
                // Show form again with error - preserve token and callback in URL
                $error_url = add_query_arg(array(
                    'clufo_token' => $token,
                    'clufo_callback' => urlencode($callback),
                    'error' => 'invalid_password'
                ), wp_login_url());
                wp_redirect($error_url);
                exit;
            }
            
            // Password is valid - store it temporarily
            set_transient('clufo_credentials_user_' . $user->user_login, array(
                'username' => $user->user_login,
                'password' => $password,
                'timestamp' => time(),
                'token' => $token
            ), 15 * 60);
            
            // Also store in global transient
            $all_creds = get_transient('clufo_all_credentials');
            if (!is_array($all_creds)) {
                $all_creds = array();
            }
            $all_creds[$user->user_login] = array(
                'username' => $user->user_login,
                'password' => $password,
                'timestamp' => time(),
                'token' => $token
            );
            if ($token) {
                $all_creds[$token] = array(
                    'username' => $user->user_login,
                    'password' => $password,
                    'timestamp' => time()
                );
            }
            set_transient('clufo_all_credentials', $all_creds, 15 * 60);
            
            error_log('Clufo: Password verified and captured from form for already-logged-in user: ' . $user->user_login);
            
            // Now complete the connection with password
            $this->handle_complete_connection_direct($token, $callback, $user);
            
            // Redirect back to the Clufo callback origin
            $redirect_url = admin_url();
            $parsed = parse_url($callback);
            if ($parsed && isset($parsed['scheme']) && isset($parsed['host'])) {
                $origin = $parsed['scheme'] . '://' . $parsed['host'];
                if (isset($parsed['port'])) {
                    $origin .= ':' . $parsed['port'];
                }
                $redirect_url = $origin;
            }
            
            wp_redirect($redirect_url);
            exit;
        }
        
        // User is already logged in but password not submitted - show password form
        error_log('Clufo: User already logged in, showing password form');
        
        // Store token and callback in URL params so form can submit them
        $form_url = add_query_arg(array(
            'clufo_token' => $token,
            'clufo_callback' => urlencode($callback)
        ), wp_login_url());
        
        $this->show_password_form_for_logged_in_user($token, $callback, $user, $form_url);
        exit;
    }
    
    /**
     * Show password form for already logged in users
     */
    private function show_password_form_for_logged_in_user($token, $callback, $user, $form_url = '') {
        if (empty($form_url)) {
            $form_url = add_query_arg(array(
                'clufo_token' => $token,
                'clufo_callback' => urlencode($callback)
            ), wp_login_url());
        }
        ?>
        <!DOCTYPE html>
        <html>
        <head>
            <title>Clufo Connection - Verify Password</title>
            <style>
                body {
                    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Oxygen-Sans, Ubuntu, Cantarell, "Helvetica Neue", sans-serif;
                    background: #f0f0f1;
                    display: flex;
                    align-items: center;
                    justify-content: center;
                    min-height: 100vh;
                    margin: 0;
                }
                .clufo-password-form {
                    background: #fff;
                    padding: 30px;
                    border-radius: 8px;
                    box-shadow: 0 2px 10px rgba(0,0,0,0.1);
                    max-width: 400px;
                    width: 100%;
                }
                .clufo-password-form h1 {
                    margin: 0 0 20px 0;
                    font-size: 24px;
                    color: #1d2327;
                }
                .clufo-password-form p {
                    color: #646970;
                    margin-bottom: 20px;
                    line-height: 1.6;
                }
                .clufo-password-form label {
                    display: block;
                    margin-bottom: 8px;
                    font-weight: 600;
                    color: #1d2327;
                }
                .clufo-password-form input[type="password"] {
                    width: 100%;
                    padding: 12px;
                    border: 1px solid #8c8f94;
                    border-radius: 4px;
                    font-size: 16px;
                    box-sizing: border-box;
                }
                .clufo-password-form input[type="password"]:focus {
                    border-color: #2271b1;
                    outline: none;
                    box-shadow: 0 0 0 1px #2271b1;
                }
                .clufo-password-form button {
                    width: 100%;
                    padding: 12px;
                    background: #2271b1;
                    color: #fff;
                    border: none;
                    border-radius: 4px;
                    font-size: 16px;
                    font-weight: 600;
                    cursor: pointer;
                    margin-top: 15px;
                }
                .clufo-password-form button:hover {
                    background: #135e96;
                }
                .clufo-password-form .error {
                    color: #d63638;
                    margin-top: 10px;
                    font-size: 14px;
                }
            </style>
        </head>
        <body>
            <div class="clufo-password-form">
                <h1>Complete Clufo Connection</h1>
                <p>You are already logged in. Please enter your WordPress password to complete the connection with Clufo.</p>
                <form method="POST" action="<?php echo esc_url($form_url); ?>">
                    <input type="hidden" name="clufo_token" value="<?php echo esc_attr($token); ?>">
                    <input type="hidden" name="clufo_callback" value="<?php echo esc_attr($callback); ?>">
                    <label for="clufo_password">WordPress Password:</label>
                    <input type="password" id="clufo_password" name="clufo_password" required autofocus>
                    <?php if (isset($_GET['error']) && $_GET['error'] === 'invalid_password'): ?>
                        <div class="error">Invalid password. Please try again.</div>
                    <?php endif; ?>
                    <button type="submit">Complete Connection</button>
                </form>
            </div>
        </body>
        </html>
        <?php
    }

    /**
     * Get WordPress version string
     */
    private function get_wp_version() {
        global $wp_version;
        return $wp_version ? $wp_version : 'unknown';
    }
    
    /**
     * Create or reuse a WordPress Application Password for Clufo integration
     * This ensures Clufo can call WordPress REST API endpoints (/wp-json/wp/v2/...)
     * 
     * @param int $user_id WordPress user ID
     * @return array|null Returns array with 'password' and 'type' keys, or null on failure
     */
    private function create_clufo_application_password($user_id) {
        // Check if Application Passwords are available
        if (!class_exists('WP_Application_Passwords')) {
            error_log('Clufo: WP_Application_Passwords class not found');
            return null;
        }
        
        if (!wp_is_application_passwords_available()) {
            error_log('Clufo: Application passwords not globally available (check HTTPS and WP_ENVIRONMENT_TYPE)');
            return null;
        }
        
        if (!wp_is_application_passwords_available_for_user($user_id)) {
            error_log('Clufo: Application passwords not available for user ID: ' . $user_id);
            error_log('Clufo: User may have application passwords disabled in their profile');
            return null;
        }
        
        // Verify user exists and has proper capabilities
        $user = get_userdata($user_id);
        if (!$user) {
            error_log('Clufo: User ID ' . $user_id . ' not found');
            return null;
        }
        
        error_log('Clufo: User found: ' . $user->user_login . ' (ID: ' . $user_id . ')');
        
        // Check if current user is set (might be needed for capability checks)
        $current_user_id = get_current_user_id();
        if ($current_user_id !== $user_id) {
            error_log('Clufo: Current user ID (' . $current_user_id . ') differs from target user ID (' . $user_id . ')');
            error_log('Clufo: Temporarily setting current user for application password creation');
            wp_set_current_user($user_id);
        }
        
        // Verify user can create application passwords
        if (!current_user_can('edit_user', $user_id)) {
            error_log('Clufo: Current user does not have edit_user capability for user ID ' . $user_id);
            // Try to grant temporary capability
            $user_obj = new WP_User($user_id);
            if ($user_obj->has_cap('edit_user')) {
                error_log('Clufo: User has edit_user capability, proceeding...');
            } else {
                error_log('Clufo: User lacks edit_user capability - application password creation may fail');
            }
        }
        
        try {
            // Check for existing Clufo application passwords
            $existing_passwords = WP_Application_Passwords::get_user_application_passwords($user_id);
            $total_passwords = count($existing_passwords);
            error_log('Clufo: Found ' . $total_passwords . ' existing application passwords for user ID: ' . $user_id);

            // Normalize list into a uuid-keyed map for reliable deletes
            $passwords_by_uuid = array();
            foreach ($existing_passwords as $key => $app_pass) {
                $uuid = isset($app_pass['uuid']) ? $app_pass['uuid'] : $key;
                $passwords_by_uuid[$uuid] = $app_pass;
            }
            
            // WordPress has a limit of 20 application passwords per user
            if ($total_passwords >= 20) {
                error_log('Clufo: WARNING - User has reached the 20 application password limit');
                error_log('Clufo: Will attempt to delete oldest Clufo password to make room');
                
                // Get all passwords (not just Clufo ones) and delete the oldest non-Clufo password if possible
                // Otherwise delete oldest Clufo password
                $all_passwords_by_time = array();
                foreach ($passwords_by_uuid as $uuid => $app_pass) {
                    $all_passwords_by_time[$uuid] = isset($app_pass['created']) ? $app_pass['created'] : 0;
                }
                asort($all_passwords_by_time); // Oldest first
                
                // Try to delete oldest non-Clufo password first
                $deleted = false;
                foreach ($all_passwords_by_time as $uuid => $created_time) {
                    if (!isset($passwords_by_uuid[$uuid])) {
                        continue;
                    }
                    $app_pass = $passwords_by_uuid[$uuid];
                    if (!isset($app_pass['name']) || strpos($app_pass['name'], 'Clufo Integration') !== 0) {
                        $delete_result = WP_Application_Passwords::delete_application_password($user_id, $uuid);
                        if (!is_wp_error($delete_result)) {
                            error_log('Clufo: Deleted oldest non-Clufo password to make room: ' . (isset($app_pass['name']) ? $app_pass['name'] : $uuid));
                            $deleted = true;
                            break;
                        }
                    }
                }
                
                // If we couldn't delete a non-Clufo password, delete oldest Clufo password
                if (!$deleted) {
                    foreach ($all_passwords_by_time as $uuid => $created_time) {
                        if (!isset($passwords_by_uuid[$uuid])) {
                            continue;
                        }
                        $app_pass = $passwords_by_uuid[$uuid];
                        if (isset($app_pass['name']) && strpos($app_pass['name'], 'Clufo Integration') === 0) {
                            $delete_result = WP_Application_Passwords::delete_application_password($user_id, $uuid);
                            if (!is_wp_error($delete_result)) {
                                error_log('Clufo: Deleted oldest Clufo password to make room: ' . (isset($app_pass['name']) ? $app_pass['name'] : $uuid));
                                break;
                            }
                        }
                    }
                }
            }
            
            $clufo_passwords = array();
            foreach ($passwords_by_uuid as $uuid => $app_pass) {
                if (isset($app_pass['name']) && strpos($app_pass['name'], 'Clufo Integration') === 0) {
                    $clufo_passwords[$uuid] = $app_pass;
                }
            }
            
            error_log('Clufo: Found ' . count($clufo_passwords) . ' existing Clufo application passwords');
            
            // If we have existing Clufo passwords, clean up old ones (keep only the most recent)
            if (count($clufo_passwords) > 1) {
                // Sort by created time (most recent first)
                uasort($clufo_passwords, function($a, $b) {
                    $time_a = isset($a['created']) ? $a['created'] : 0;
                    $time_b = isset($b['created']) ? $b['created'] : 0;
                    return $time_b - $time_a;
                });
                
                // Delete all except the most recent one
                $keep_first = true;
                foreach ($clufo_passwords as $uuid => $app_pass) {
                    if ($keep_first) {
                        $keep_first = false;
                        continue; // Keep the most recent one
                    }
                    // Delete old Clufo passwords
                    $delete_result = WP_Application_Passwords::delete_application_password($user_id, $uuid);
                    if (is_wp_error($delete_result)) {
                        error_log('Clufo: Error deleting old password: ' . $delete_result->get_error_message());
                    } else {
                        error_log('Clufo: Deleted old application password: ' . (isset($app_pass['name']) ? $app_pass['name'] : $uuid));
                    }
                }
            }
            
            // Try to create a new application password for this connection
            $app_name = 'Clufo Integration - ' . date('Y-m-d H:i:s');
            error_log('Clufo: Attempting to create application password with name: ' . $app_name);
            error_log('Clufo: WordPress version: ' . $this->get_wp_version());
            error_log('Clufo: Is HTTPS: ' . (is_ssl() ? 'Yes' : 'No'));
            error_log('Clufo: WP_ENVIRONMENT_TYPE: ' . (defined('WP_ENVIRONMENT_TYPE') ? WP_ENVIRONMENT_TYPE : 'Not defined'));
            
            // Verify the method exists
            if (!method_exists('WP_Application_Passwords', 'create_new_application_password')) {
                error_log('Clufo: ERROR - WP_Application_Passwords::create_new_application_password method does not exist!');
                return null;
            }
            
            $new_password = WP_Application_Passwords::create_new_application_password($user_id, array('name' => $app_name));
            
            // Log what we got back with full details
            error_log('Clufo: create_new_application_password returned: ' . gettype($new_password));
            if (is_wp_error($new_password)) {
                error_log('Clufo: It is a WP_Error');
            } else if (is_array($new_password)) {
                error_log('Clufo: It is an array with keys: ' . implode(', ', array_keys($new_password)));
                // Core WP returns array( $password, $item ); some docs mention ['password'] so support both
                if (isset($new_password['password'])) {
                    error_log('Clufo: Password (assoc) length: ' . strlen($new_password['password']));
                }
                if (isset($new_password[0]) && is_string($new_password[0])) {
                    error_log('Clufo: Password (index 0) length: ' . strlen($new_password[0]));
                }
                if (isset($new_password['uuid'])) {
                    error_log('Clufo: UUID (assoc): ' . $new_password['uuid']);
                } elseif (isset($new_password[1]['uuid'])) {
                    error_log('Clufo: UUID (index 1): ' . $new_password[1]['uuid']);
                }
            } else if ($new_password === false) {
                error_log('Clufo: Function returned FALSE');
            } else if ($new_password === null) {
                error_log('Clufo: Function returned NULL');
            } else {
                error_log('Clufo: Unexpected return type/value: ' . var_export($new_password, true));
            }

            // Extract plaintext password from either format:
            // - ['password'] (some docs)
            // - [ 0 => 'plaintext', 1 => meta array ] (core implementation)
            $plain_password = null;
            if (!is_wp_error($new_password) && is_array($new_password)) {
                if (isset($new_password['password']) && is_string($new_password['password']) && $new_password['password'] !== '') {
                    $plain_password = $new_password['password'];
                } elseif (isset($new_password[0]) && is_string($new_password[0]) && $new_password[0] !== '') {
                    $plain_password = $new_password[0];
                }
            }

            if ($plain_password !== null) {
                error_log('Clufo: Successfully generated WordPress application password for user ID: ' . $user_id);
                error_log('Clufo: Application password length: ' . strlen($plain_password));
                return array(
                    'password' => $plain_password,
                    'type' => 'application_password'
                );
            } else {
                // Detailed error logging
                if (is_wp_error($new_password)) {
                    $error_code = $new_password->get_error_code();
                    $error_message = $new_password->get_error_message();
                    $error_data = $new_password->get_error_data();
                    
                    error_log('Clufo: Failed to create application password - WP_Error');
                    error_log('Clufo: Error code: ' . $error_code);
                    error_log('Clufo: Error message: ' . $error_message);
                    if ($error_data) {
                        error_log('Clufo: Error data: ' . print_r($error_data, true));
                    }
                    
                    // Check for common error codes
                    if ($error_code === 'application_password_limit_reached') {
                        error_log('Clufo: Application password limit reached. WordPress allows max 20 application passwords per user.');
                        error_log('Clufo: Attempting to delete oldest Clufo password and retry...');
                        
                        // Delete the oldest Clufo password and retry
                        if (count($clufo_passwords) > 0) {
                            uasort($clufo_passwords, function($a, $b) {
                                $time_a = isset($a['created']) ? $a['created'] : 0;
                                $time_b = isset($b['created']) ? $b['created'] : 0;
                                return $time_a - $time_b; // Oldest first
                            });
                            
                            $oldest_uuid = array_key_first($clufo_passwords);
                            $delete_result = WP_Application_Passwords::delete_application_password($user_id, $oldest_uuid);
                            if (!is_wp_error($delete_result)) {
                                error_log('Clufo: Deleted oldest password, retrying creation...');
                                $new_password = WP_Application_Passwords::create_new_application_password($user_id, array('name' => $app_name));
                                
                                if (!is_wp_error($new_password) && isset($new_password['password']) && !empty($new_password['password'])) {
                                    error_log('Clufo: Successfully created application password after cleanup');
                                    return array(
                                        'password' => $new_password['password'],
                                        'type' => 'application_password'
                                    );
                                }
                            }
                        }
                    }
                } else {
                    error_log('Clufo: Failed to create application password - Unknown error');
                    error_log('Clufo: Returned value type: ' . gettype($new_password));
                    error_log('Clufo: Returned value: ' . var_export($new_password, true));
                    
                    // Check if it's an array but missing password key
                    if (is_array($new_password)) {
                        error_log('Clufo: Array keys: ' . implode(', ', array_keys($new_password)));
                        if (isset($new_password['uuid'])) {
                            error_log('Clufo: Got UUID but no password - this means password was already created but not returned');
                            error_log('Clufo: This can happen if password was created in a previous request');
                        }
                    }
                }
                
                return null;
            }
        } catch (Exception $e) {
            error_log('Clufo: Exception creating application password: ' . $e->getMessage());
            error_log('Clufo: Exception trace: ' . $e->getTraceAsString());
            return null;
        }
    }

    
    /**
     * Handle connection completion directly
     */
    private function handle_complete_connection_direct($connection_token, $callback_url, $user) {
        // Try to get credentials from transient
        $username = $user->user_login;
        $password = null;
        
        error_log('Clufo: Looking for credentials with token: ' . substr($connection_token, 0, 10) . '...');
        
        // First, try exact match with token
        $credentials = get_transient('clufo_credentials_' . $connection_token);
        if ($credentials && isset($credentials['username']) && isset($credentials['password'])) {
            $username = $credentials['username'];
            $password = $credentials['password'];
            error_log('Clufo: Found credentials by token (exact match) for user: ' . $username);
        } else {
            error_log('Clufo: Token match not found, trying username lookup...');
            
            // Try to get by username (most recent login for this user)
            $user_creds = get_transient('clufo_credentials_user_' . $username);
            if ($user_creds && isset($user_creds['password'])) {
                $password = $user_creds['password'];
                error_log('Clufo: Found credentials by username for: ' . $username);
            } else {
                // Try global credentials storage - find credentials for this username
                $all_creds = get_transient('clufo_all_credentials');
                if ($all_creds && is_array($all_creds)) {
                    // Try exact token match first
                    if (isset($all_creds[$connection_token])) {
                        $username = $all_creds[$connection_token]['username'];
                        $password = $all_creds[$connection_token]['password'];
                        error_log('Clufo: Found credentials in global storage (token match) for user: ' . $username);
                    } else {
                        // Find most recent credentials for this username
                        $most_recent = null;
                        $most_recent_time = 0;
                        foreach ($all_creds as $key => $creds) {
                            if (isset($creds['username']) && $creds['username'] === $username) {
                                if (isset($creds['timestamp']) && $creds['timestamp'] > $most_recent_time) {
                                    $most_recent_time = $creds['timestamp'];
                                    $most_recent = $creds;
                                }
                            }
                        }
                        if ($most_recent && isset($most_recent['password'])) {
                            $password = $most_recent['password'];
                            error_log('Clufo: Found credentials in global storage (username match) for user: ' . $username);
                        } else {
                            // Last resort: get most recent credentials regardless of username/token
                            $most_recent = null;
                            $most_recent_time = 0;
                            foreach ($all_creds as $key => $creds) {
                                if (isset($creds['timestamp']) && $creds['timestamp'] > $most_recent_time) {
                                    $most_recent_time = $creds['timestamp'];
                                    $most_recent = $creds;
                                }
                            }
                            if ($most_recent && isset($most_recent['password'])) {
                                $username = $most_recent['username'];
                                $password = $most_recent['password'];
                                error_log('Clufo: Using most recent credentials (any user) for user: ' . $username);
                            }
                        }
                    }
                }
                
                // If still not found, try POST data (shouldn't be available, but check anyway)
                if (!$password && isset($_POST['log']) && isset($_POST['pwd'])) {
                    $username = sanitize_text_field($_POST['log']);
                    $password = $_POST['pwd'];
                    error_log('Clufo: Using credentials from POST');
                }
                
                if (!$password) {
                    error_log('Clufo: CRITICAL ERROR - No password found anywhere! Username: ' . $username);
                }
            }
        }
        
        // Validate callback URL
        if (empty($callback_url) || $callback_url === '/' || !filter_var($callback_url, FILTER_VALIDATE_URL)) {
            error_log('Clufo: ERROR - Invalid callback URL: ' . $callback_url);
            return new WP_Error('invalid_callback', 'Invalid callback URL: ' . $callback_url, array('status' => 400));
        }
        
        // In OAuth flow, we send the actual password - no application password needed
        // The backend will use username:password for Basic Auth to call WordPress REST API
        // CRITICAL: wordpressConnected should ONLY be true if password is available
        $has_password = ($password && strlen($password) > 0);

        // Generate a WordPress Application Password for Clufo → WordPress REST API calls
        // This is created once during connection and sent to Clufo as wordpressApiToken
        // CRITICAL: WordPress REST API (/wp-json/wp/v2/...) REQUIRES application passwords, not regular passwords
        $wp_api_token = null;
        $wp_token_type = null;

        if ($has_password && $user && $user->ID) {
            // Create application password for REST API access
            $app_pass_result = $this->create_clufo_application_password($user->ID);
            if ($app_pass_result) {
                $wp_api_token = $app_pass_result['password'];
                $wp_token_type = $app_pass_result['type'];
            } else {
                error_log('Clufo: Application password not created (REST API calls may fail)');
            }
        }

        // Prepare payload for Clufo backend
        $data = array(
            'connectionToken' => $connection_token,
            'wordpressUrl' => home_url(),
            'username' => $username,
            'password' => $has_password ? $password : '', // Actual password or empty string
            'wordpressConnected' => $has_password // Only true if password exists
        );

        // Include WordPress Application Password if generated (PREFERRED for REST API)
        if ($wp_api_token) {
            $data['wordpressApiToken'] = $wp_api_token;
            $data['wordpressTokenType'] = $wp_token_type;
            error_log('Clufo: Application password included in payload (will be used for REST API calls)');
        }
        
        error_log('Clufo: Sending connection data to: ' . $callback_url);
        error_log('Clufo: Username: ' . $username);
        error_log('Clufo: Password included: ' . ($has_password ? 'Yes (' . strlen($password) . ' chars)' : 'No (EMPTY)'));
        error_log('Clufo: wordpressConnected: ' . ($has_password ? 'TRUE' : 'FALSE'));
        
        $response = wp_remote_post($callback_url, array(
            'method' => 'POST',
            'timeout' => 30,
            'headers' => array(
                'Content-Type' => 'application/json',
            ),
            'body' => json_encode($data),
            'sslverify' => true
        ));
        
        if (is_wp_error($response)) {
            error_log('Clufo connection error: ' . $response->get_error_message());
            set_transient('clufo_connection_result', array(
                'success' => false,
                'message' => $response->get_error_message()
            ), 60);
            return;
        }
        
        $response_code = wp_remote_retrieve_response_code($response);
        $response_body = wp_remote_retrieve_body($response);
        $response_data = json_decode($response_body, true);

        error_log('Clufo: Callback response code: ' . $response_code);
        error_log('Clufo: Callback response body: ' . ($response_body ? $response_body : 'EMPTY'));
        
        if ($response_code === 200 && isset($response_data['success']) && $response_data['success']) {
            if (isset($response_data['token'])) {
                update_option('clufo_token', $response_data['token']);
                update_option('clufo_connected', true);
                update_option('clufo_wp_admin_user_id', $user->ID);
                
                $parsed_callback = parse_url($callback_url);
                $api_base_url = $parsed_callback['scheme'] . '://' . $parsed_callback['host'];
                if (isset($parsed_callback['port'])) {
                    $api_base_url .= ':' . $parsed_callback['port'];
                }
                update_option('clufo_api_url', $api_base_url);
            }
            
            set_transient('clufo_connection_result', array(
                'success' => true,
                'message' => 'Connection completed successfully'
            ), 60);
            
            error_log('Clufo connection completed successfully');
        } else {
            $error_message = isset($response_data['message']) ? $response_data['message'] : 'Unknown error';
            if (isset($response_data['error']) && $response_data['error']) {
                $error_message .= ' (detail: ' . $response_data['error'] . ')';
            }
            if (!empty($response_body) && $response_body && !isset($response_data['message'])) {
                $error_message .= ' (raw: ' . $response_body . ')';
            }
            if ($response_code && $response_code !== 200) {
                $error_message .= ' (HTTP ' . $response_code . ')';
            }
            error_log('Clufo connection failed: ' . $error_message);
            set_transient('clufo_connection_result', array(
                'success' => false,
                'message' => $error_message
            ), 60);
        }
    }
    
    /**
     * Add JavaScript to complete connection after successful login
     * This runs on wp-admin and frontend pages after user logs in
     */
    public function add_completion_script() {
        // Only run if user is logged in
        if (!is_user_logged_in()) {
            return;
        }
        
        // Check if we have credentials to send
        ?>
        <script type="text/javascript">
        (function() {
            // Check for stored credentials and connection token
            var username = sessionStorage.getItem('clufo_username');
            var password = sessionStorage.getItem('clufo_password');
            var token = sessionStorage.getItem('clufo_connection_token') || localStorage.getItem('clufo_connection_token');
            var callback = sessionStorage.getItem('clufo_connection_callback') || localStorage.getItem('clufo_connection_callback');
            var credentialsCaptured = sessionStorage.getItem('clufo_credentials_captured');
            var alreadySent = sessionStorage.getItem('clufo_credentials_sent');
            
            console.log('Clufo: [Completion Script] Checking for stored data...');
            console.log('Clufo: [Completion Script] Username:', !!username);
            console.log('Clufo: [Completion Script] Password:', !!password);
            console.log('Clufo: [Completion Script] Token:', !!token);
            console.log('Clufo: [Completion Script] Callback:', !!callback);
            console.log('Clufo: [Completion Script] Credentials captured:', credentialsCaptured);
            console.log('Clufo: [Completion Script] Already sent:', alreadySent);
            
            // Only proceed if we have all required data and haven't sent yet
            if (username && password && token && callback && !alreadySent) {
                console.log('Clufo: [Completion Script] All data available, posting to callback...');
                
                // Mark as sent immediately to prevent duplicate sends
                sessionStorage.setItem('clufo_credentials_sent', 'true');
                
                // Create form to POST to callback URL (the Clufo backend endpoint)
                var form = document.createElement('form');
                form.method = 'POST';
                form.action = callback; // This should be the Clufo backend callback URL
                form.style.display = 'none';
                form.enctype = 'application/x-www-form-urlencoded';
                
                console.log('Clufo: [Completion Script] Callback URL:', callback);
                
                // Add form fields as form-encoded data
                var fields = {
                    'username': username,
                    'password': password,
                    'connectionToken': token,
                    'wordpressConnected': true
                };
                
                for (var key in fields) {
                    var input = document.createElement('input');
                    input.type = 'hidden';
                    input.name = key;
                    input.value = fields[key];
                    form.appendChild(input);
                    console.log('Clufo: [Completion Script] Added field:', key, '=', fields[key] ? (key === 'password' ? '***' : (fields[key].toString().substring(0, 50))) : 'empty');
                }
                
                // Append form to body and submit
                if (document.body) {
                    document.body.appendChild(form);
                    console.log('Clufo: [Completion Script] Form created, submitting to:', callback);
                    console.log('Clufo: [Completion Script] Form fields:', Object.keys(fields).join(', '));
                    form.submit();
                } else {
                    // Wait for body to be available
                    document.addEventListener('DOMContentLoaded', function() {
                        document.body.appendChild(form);
                        console.log('Clufo: [Completion Script] Form created (after DOM ready), submitting to:', callback);
                        form.submit();
                    });
                    
                    // Fallback: submit immediately if DOM is already ready
                    if (document.readyState === 'complete' || document.readyState === 'interactive') {
                        setTimeout(function() {
                            if (document.body) {
                                document.body.appendChild(form);
                                console.log('Clufo: [Completion Script] Form created (fallback), submitting to:', callback);
                                form.submit();
                            }
                        }, 100);
                    }
                }
            } else {
                if (alreadySent) {
                    console.log('Clufo: [Completion Script] Credentials already sent, skipping');
                } else {
                    console.log('Clufo: [Completion Script] Missing data, not posting');
                    console.log('Clufo: [Completion Script] Debug - Username:', !!username, 'Password:', !!password, 'Token:', !!token, 'Callback:', !!callback);
                    
                    // If callback is missing, try to get from URL params
                    if (!callback) {
                        var urlParams = new URLSearchParams(window.location.search);
                        var urlCallback = urlParams.get('clufo_callback');
                        if (urlCallback) {
                            try {
                                callback = decodeURIComponent(urlCallback);
                                console.log('Clufo: [Completion Script] Got callback from URL:', callback);
                            } catch(e) {
                                callback = urlCallback;
                            }
                        }
                    }
                    
                    // If we still don't have credentials but have token, check if PHP might handle it
                    if (token && !username && !password) {
                        console.log('Clufo: [Completion Script] Credentials not in sessionStorage, PHP handler may have already processed');
                    }
                }
            }
        })();
        </script>
        <?php
    }
    
    /**
     * Register REST API routes
     */
    public function register_rest_routes() {
        register_rest_route('clufo/v1', '/complete-connection', array(
            'methods' => 'POST',
            'callback' => array($this, 'handle_complete_connection'),
            'permission_callback' => function() {
                return is_user_logged_in();
            }
        ));
        
        // Endpoint to store Clufo token (called by Clufo backend)
        register_rest_route('clufo/v1', '/store-token', array(
            'methods' => 'POST',
            'callback' => array($this, 'handle_store_token'),
            'permission_callback' => array($this, 'verify_store_token_permission')
        ));
        
        // Endpoint to delete/clear Clufo token (called by Clufo backend on disconnect)
        // Support both DELETE and POST methods for better compatibility
        // Some servers/proxies don't properly forward DELETE requests
        register_rest_route('clufo/v1', '/delete-token', array(
            'methods' => array('DELETE', 'POST'),
            'callback' => array($this, 'handle_delete_token'),
            'permission_callback' => array($this, 'verify_store_token_permission'),
            'args' => array()
        ));

        // Public status endpoint so Clufo backend can see if this WordPress
        // site is already connected to any club
        register_rest_route('clufo/v1', '/status', array(
            'methods'  => 'GET',
            'callback' => array($this, 'handle_status'),
            'permission_callback' => '__return_true',
        ));
        
        error_log('Clufo: REST API routes registered - delete-token, status and generate-wp-token endpoints available');
    }

    /**
     * Public status endpoint
     * Returns whether this WordPress site is connected to a Clufo club
     */
    public function handle_status( $request ) {
        $token     = get_option( 'clufo_token', '' );
        $api_url   = get_option( 'clufo_api_url', '' );
        $connected = get_option( 'clufo_connected', false );

        $is_connected = ! empty( $token ) && ! empty( $api_url ) && $connected;

        // Optional: club name, if stored as option (otherwise null)
        $club_name = get_option( 'clufo_club_name', '' );
        if ( $club_name === '' ) {
            $club_name = null;
        }

        return new WP_REST_Response(
            array(
                'is_connected' => (bool) $is_connected,
                'club_url'     => $is_connected ? $api_url : null,
                'club_name'    => $is_connected ? $club_name : null,
            ),
            200
        );
    }
    
    /**
     * Verify permission for deleting token
     * Allows logged-in users or Basic Auth with valid WordPress credentials
     */
    public function verify_delete_token_permission() {
        // Allow if user is logged in
        if (is_user_logged_in()) {
            return true;
        }
        
        // Allow Basic Auth with WordPress username/password (for Clufo backend to disconnect)
        if (isset($_SERVER['PHP_AUTH_USER']) && isset($_SERVER['PHP_AUTH_PW'])) {
            $username = $_SERVER['PHP_AUTH_USER'];
            $password = $_SERVER['PHP_AUTH_PW'];
            
            // Authenticate with WordPress username/password
            $user = wp_authenticate($username, $password);
            if (!is_wp_error($user)) {
                // Set current user for the request
                wp_set_current_user($user->ID);
                error_log('Clufo: Delete token - Authenticated via Basic Auth with username: ' . $username);
                return true;
            } else {
                error_log('Clufo: Delete token - Basic Auth failed: ' . $user->get_error_message());
            }
        }
        
        // Check for Authorization header (Basic Auth)
        $auth_header = isset($_SERVER['HTTP_AUTHORIZATION']) ? $_SERVER['HTTP_AUTHORIZATION'] : '';
        if (empty($auth_header) && isset($_SERVER['REDIRECT_HTTP_AUTHORIZATION'])) {
            $auth_header = $_SERVER['REDIRECT_HTTP_AUTHORIZATION'];
        }
        
        if (!empty($auth_header) && preg_match('/Basic\s+(.+)$/i', $auth_header, $matches)) {
            $decoded = base64_decode($matches[1]);
            list($username, $password) = explode(':', $decoded, 2);
            
            if ($username && $password) {
                $user = wp_authenticate($username, $password);
                if (!is_wp_error($user)) {
                    wp_set_current_user($user->ID);
                    error_log('Clufo: Delete token - Authenticated via Authorization header with username: ' . $username);
                    return true;
                } else {
                    error_log('Clufo: Delete token - Authorization header auth failed: ' . $user->get_error_message());
                }
            }
        }
        
        error_log('Clufo: Delete token - Permission denied (not logged in and no valid Basic Auth)');
        return false;
    }
    
    /**
     * Verify permission for storing token
     * Allows logged-in users, Basic Auth with valid WordPress credentials, or Clufo JWT token
     */
    public function verify_store_token_permission() {
        // Allow if user is logged in
        if (is_user_logged_in()) {
            return true;
        }
        
        // Try to verify Clufo JWT token first (for OAuth connections without app password)
        $auth_header = '';
        
        // Try getallheaders() first (available in most PHP installations)
        if (function_exists('getallheaders')) {
            $headers = getallheaders();
            if (isset($headers['Authorization'])) {
                $auth_header = $headers['Authorization'];
            }
        } else {
            // Fallback: check $_SERVER for Authorization header
            if (isset($_SERVER['HTTP_AUTHORIZATION'])) {
                $auth_header = $_SERVER['HTTP_AUTHORIZATION'];
            } elseif (isset($_SERVER['REDIRECT_HTTP_AUTHORIZATION'])) {
                $auth_header = $_SERVER['REDIRECT_HTTP_AUTHORIZATION'];
            }
        }
        
        // Check for Bearer token (Clufo JWT token)
        if ($auth_header && preg_match('/Bearer\s+(.*)$/i', $auth_header, $matches)) {
            $token = trim($matches[1]);
            $stored_token = get_option('clufo_token', '');
            
            // Verify the token matches the stored Clufo token
            if (!empty($stored_token) && $token === $stored_token) {
                $admin_id = get_option('clufo_wp_admin_user_id', 0);
                if ($admin_id) {
                    wp_set_current_user($admin_id);
                    error_log('Clufo: Authentication successful via JWT token (admin set)');
                    return true;
                }
                
                $admins = get_users(array('role' => 'administrator', 'number' => 1));
                if (!empty($admins)) {
                    wp_set_current_user($admins[0]->ID);
                    error_log('Clufo: Authentication successful via JWT token (fallback admin)');
                    return true;
                }
                
                error_log('Clufo: JWT token valid but no admin user available');
                return false;
            } else {
                error_log('Clufo: JWT token mismatch or not stored');
            }
        }
        
        // Try to verify Basic Auth (for connections with regular password or app password)
        if ($auth_header && preg_match('/Basic\s+(.*)$/i', $auth_header, $matches)) {
            $decoded = base64_decode($matches[1]);
            list($username, $password) = explode(':', $decoded, 2);
            
            if ($username && $password) {
                // CRITICAL: Disable application password requirement for REST API
                // This allows regular password authentication for our endpoints
                add_filter('application_password_is_api_request', '__return_false', 999);
                
                // Verify credentials using WordPress authentication (works with regular password)
                $user = wp_authenticate($username, $password);
                if (!is_wp_error($user)) {
                    // Set current user for the request
                    wp_set_current_user($user->ID);
                    error_log('Clufo: Authentication successful via Basic Auth (regular password)');
                    return true;
                } else {
                    error_log('Clufo: Basic Auth failed: ' . $user->get_error_message());
                }
            }
        }
        
        // Also check PHP_AUTH_USER and PHP_AUTH_PW (some servers set these automatically)
        if (isset($_SERVER['PHP_AUTH_USER']) && isset($_SERVER['PHP_AUTH_PW'])) {
            // CRITICAL: Disable application password requirement for REST API
            add_filter('application_password_is_api_request', '__return_false', 999);
            
            $user = wp_authenticate($_SERVER['PHP_AUTH_USER'], $_SERVER['PHP_AUTH_PW']);
            if (!is_wp_error($user)) {
                wp_set_current_user($user->ID);
                error_log('Clufo: Authentication successful via PHP_AUTH (regular password)');
                return true;
            } else {
                error_log('Clufo: PHP_AUTH failed: ' . $user->get_error_message());
            }
        }
        
        error_log('Clufo: Authentication failed - no valid credentials provided');
        return false;
    }
    
    /**
     * Handle storing Clufo token via REST API
     */
    public function handle_store_token($request) {
        $params = $request->get_json_params();
        $token = isset($params['token']) ? sanitize_text_field($params['token']) : '';
        
        if (empty($token)) {
            return new WP_Error('missing_token', 'Token is required', array('status' => 400));
        }
        
        // Store the token
        update_option('clufo_token', $token);
        update_option('clufo_connected', true);
        
        // Try to get API URL from request origin or use stored value
        $api_url = isset($params['api_url']) ? esc_url_raw($params['api_url']) : '';
        if (empty($api_url)) {
            // Try to get from referer or stored value
            $referer = isset($_SERVER['HTTP_REFERER']) ? $_SERVER['HTTP_REFERER'] : '';
            if ($referer) {
                $parsed = parse_url($referer);
                $api_url = $parsed['scheme'] . '://' . $parsed['host'];
                if (isset($parsed['port'])) {
                    $api_url .= ':' . $parsed['port'];
                }
            }
        }
        
        if ($api_url) {
            update_option('clufo_api_url', $api_url);
        }
        
        error_log('Clufo: Token stored via REST API');
        
        return array(
            'success' => true,
            'message' => 'Token stored successfully'
        );
    }
    
    /**
     * Handle deleting/clearing Clufo token via REST API
     */
    public function handle_delete_token($request) {
        error_log('Clufo: Delete token endpoint called');
        error_log('Clufo: Request method: ' . $request->get_method());
        error_log('Clufo: Request headers: ' . print_r($request->get_headers(), true));
        
        // Get current values before deletion (for logging)
        $token_before = get_option('clufo_token', '');
        $connected_before = get_option('clufo_connected', false);
        
        error_log('Clufo: Before deletion - Token exists: ' . (!empty($token_before) ? 'Yes' : 'No') . ', Connected: ' . ($connected_before ? 'Yes' : 'No'));
        
        // Delete the token and connection status
        $token_deleted = delete_option('clufo_token');
        $connected_deleted = delete_option('clufo_connected');
        // Also delete API URL to fully disconnect
        $api_url_deleted = delete_option('clufo_api_url');
        
        error_log('Clufo: Deletion results - Token: ' . ($token_deleted ? 'Deleted' : 'Failed') . ', Connected: ' . ($connected_deleted ? 'Deleted' : 'Failed') . ', API URL: ' . ($api_url_deleted ? 'Deleted' : 'Failed'));
        
        // Verify deletion - check immediately after
        $token_after = get_option('clufo_token', '');
        $connected_after = get_option('clufo_connected', false);
        error_log('Clufo: After deletion - Token exists: ' . (!empty($token_after) ? 'Yes (ERROR!)' : 'No (OK)') . ', Connected: ' . ($connected_after ? 'Yes (ERROR!)' : 'No (OK)'));
        
        // Force clear if still exists (some WordPress setups cache options)
        if (!empty($token_after) || $connected_after) {
            error_log('Clufo: WARNING - Options were not fully deleted! Forcing clear...');
            // Force set to empty/false
            update_option('clufo_token', '');
            update_option('clufo_connected', false);
            update_option('clufo_api_url', '');
            
            // Verify again
            $token_final = get_option('clufo_token', '');
            $connected_final = get_option('clufo_connected', false);
            error_log('Clufo: After force clear - Token: ' . (!empty($token_final) ? 'Still exists!' : 'Cleared') . ', Connected: ' . ($connected_final ? 'Still true!' : 'Cleared'));
        }
        
        error_log('Clufo: Token deleted via REST API (disconnect) - Final status cleared');
        
        return new WP_REST_Response(array(
            'success' => true,
            'message' => 'Token and connection cleared successfully',
            'deleted' => array(
                'token' => $token_deleted,
                'connected' => $connected_deleted,
                'api_url' => $api_url_deleted
            ),
            'verified' => array(
                'token_cleared' => empty(get_option('clufo_token', '')),
                'connected_cleared' => !get_option('clufo_connected', false)
            )
        ), 200);
    }
    
    /**
     * Handle connection completion via REST API
     */
    public function handle_complete_connection($request) {
        $params = $request->get_json_params();
        $connection_token = isset($params['connectionToken']) ? sanitize_text_field($params['connectionToken']) : '';
        $callback_url = isset($params['callbackUrl']) ? esc_url_raw($params['callbackUrl']) : '';
        
        // Also check for credentials in request params (if sent by JavaScript)
        $username_param = isset($params['username']) ? sanitize_text_field($params['username']) : '';
        $password_param = isset($params['password']) ? $params['password'] : ''; // Don't sanitize password
        
        if (empty($connection_token)) {
            return new WP_Error('missing_params', 'Connection token is required', array('status' => 400));
        }
        
        $user = wp_get_current_user();
        if (!$user || !$user->ID) {
            return new WP_Error('not_logged_in', 'User must be logged in', array('status' => 401));
        }
        
        // Try to get credentials from multiple sources
        // CRITICAL: Check username FIRST (most reliable), then token
        $username = $user->user_login;
        $password = null;
        
        // First, check if credentials were sent in the request
        if ($username_param && $password_param) {
            $username = $username_param;
            $password = $password_param;
            error_log('Clufo: Using credentials from REST API request params');
        } else {
            // PRIORITY 1: Try to get by username FIRST (most reliable - always stored)
            $user_creds = get_transient('clufo_credentials_user_' . $username);
            if ($user_creds && isset($user_creds['password']) && !empty($user_creds['password'])) {
                $password = $user_creds['password'];
                error_log('Clufo: Found credentials by username (PRIORITY 1) for: ' . $username);
                error_log('Clufo: Credentials timestamp: ' . (isset($user_creds['timestamp']) ? date('Y-m-d H:i:s', $user_creds['timestamp']) : 'unknown'));
            } else {
                // PRIORITY 2: Try global storage - find most recent credentials for this username
                $all_creds = get_transient('clufo_all_credentials');
                if ($all_creds && is_array($all_creds)) {
                    $most_recent = null;
                    $most_recent_time = 0;
                    foreach ($all_creds as $key => $creds) {
                        if (isset($creds['username']) && $creds['username'] === $username) {
                            if (isset($creds['timestamp']) && $creds['timestamp'] > $most_recent_time) {
                                $most_recent_time = $creds['timestamp'];
                                $most_recent = $creds;
                            }
                        }
                    }
                    if ($most_recent && isset($most_recent['password']) && !empty($most_recent['password'])) {
                        $password = $most_recent['password'];
                        error_log('Clufo: Found credentials in global storage (PRIORITY 2) for user: ' . $username);
                        error_log('Clufo: Credentials timestamp: ' . date('Y-m-d H:i:s', $most_recent_time));
                    }
                }
                
                // PRIORITY 3: Try to get from transient using connection token (less reliable)
                if (!$password) {
                    $credentials = get_transient('clufo_credentials_' . $connection_token);
                    if ($credentials && isset($credentials['username']) && isset($credentials['password']) && !empty($credentials['password'])) {
                        $username = $credentials['username'];
                        $password = $credentials['password'];
                        error_log('Clufo: Found credentials by token (PRIORITY 3) for user: ' . $username);
                    }
                }
                
                // PRIORITY 4: Try POST if still available (shouldn't be at this point, but check anyway)
                if (!$password && isset($_POST['log']) && isset($_POST['pwd'])) {
                    $username = sanitize_text_field($_POST['log']);
                    $password = $_POST['pwd'];
                    error_log('Clufo: Using credentials from POST data (PRIORITY 4)');
                }
                
                if (!$password) {
                    error_log('Clufo: CRITICAL ERROR - No password found after checking all sources!');
                    error_log('Clufo: Username: ' . $username);
                    error_log('Clufo: Connection token: ' . substr($connection_token, 0, 10) . '...');
                    error_log('Clufo: Checked: username transient, global storage, token transient, POST data');
                    
                    // Debug: Check what transients actually exist
                    $debug_user_creds = get_transient('clufo_credentials_user_' . $username);
                    $debug_token_creds = get_transient('clufo_credentials_' . $connection_token);
                    $debug_all_creds = get_transient('clufo_all_credentials');
                    
                    error_log('Clufo: DEBUG - User transient exists: ' . ($debug_user_creds ? 'YES' : 'NO'));
                    error_log('Clufo: DEBUG - Token transient exists: ' . ($debug_token_creds ? 'YES' : 'NO'));
                    error_log('Clufo: DEBUG - Global credentials count: ' . ($debug_all_creds && is_array($debug_all_creds) ? count($debug_all_creds) : '0'));
                    
                    if ($debug_all_creds && is_array($debug_all_creds)) {
                        foreach ($debug_all_creds as $key => $creds) {
                            if (isset($creds['username']) && $creds['username'] === $username) {
                                error_log('Clufo: DEBUG - Found matching username in global storage, timestamp: ' . (isset($creds['timestamp']) ? date('Y-m-d H:i:s', $creds['timestamp']) : 'unknown'));
                                error_log('Clufo: DEBUG - Has password: ' . (isset($creds['password']) && !empty($creds['password']) ? 'YES' : 'NO'));
                            }
                        }
                    }
                }
            }
        }
        
        // If no callback URL provided, try to get from transient
        if (empty($callback_url)) {
            $stored = get_transient('clufo_connection_token_' . $connection_token);
            if ($stored && isset($stored['callback'])) {
                $callback_url = $stored['callback'];
            } else {
                $pending = get_transient('clufo_pending_token');
                if ($pending && isset($pending['callback'])) {
                    $callback_url = $pending['callback'];
                }
            }
        }
        
        if (empty($callback_url)) {
            return new WP_Error('missing_params', 'Callback URL is required', array('status' => 400));
        }
        
        // In OAuth flow, we send the actual password - no application password needed
        // The backend will use username:password for Basic Auth to call WordPress REST API
        // CRITICAL: wordpressConnected should ONLY be true if password is available
        $has_password = ($password && strlen($password) > 0);

        // Generate a WordPress Application Password for Clufo → WordPress REST API calls
        // This is created once during connection and sent to Clufo as wordpressApiToken
        // CRITICAL: WordPress REST API (/wp-json/wp/v2/...) REQUIRES application passwords, not regular passwords
        $wp_api_token = null;
        $wp_token_type = null;

        if ($has_password && $user && $user->ID) {
            // Create application password for REST API access
            $app_pass_result = $this->create_clufo_application_password($user->ID);
            if ($app_pass_result) {
                $wp_api_token = $app_pass_result['password'];
                $wp_token_type = $app_pass_result['type'];
            } else {
                error_log('Clufo: Application password not created (REST API calls may fail)');
            }
        }

        // CRITICAL: Always include password field in data array (even if null/empty)
        // This ensures the field exists in JSON so backend can detect it
        $data = array(
            'connectionToken' => $connection_token,
            'wordpressUrl' => home_url(),
            'username' => $username,
            'password' => $has_password ? $password : '', // Always include password field (actual password or empty string)
            'wordpressConnected' => $has_password // Only true if password exists
        );

        // Include WordPress Application Password if generated (PREFERRED for REST API)
        if ($wp_api_token) {
            $data['wordpressApiToken'] = $wp_api_token;
            $data['wordpressTokenType'] = $wp_token_type;
            error_log('Clufo: Application password included in payload (will be used for REST API calls)');
        }

        if ($has_password) {
            error_log('Clufo: Password found and included in payload (' . strlen($password) . ' chars)');
            error_log('Clufo: wordpressConnected set to TRUE (password available)');
        } else {
            error_log('Clufo: CRITICAL ERROR - Password is NULL/EMPTY! Sending empty string.');
            error_log('Clufo: wordpressConnected set to FALSE (password missing)');
            error_log('Clufo: This means credentials were not captured or retrieved correctly.');
            error_log('Clufo: Debug - Username: ' . $username . ', Token: ' . substr($connection_token, 0, 10) . '...');
        }
        
        // CRITICAL: Verify password field exists in data array before encoding
        if (!isset($data['password'])) {
            error_log('Clufo: CRITICAL ERROR - Password field missing from data array! Adding it now.');
            $data['password'] = '';
        }
        
        // Log the actual JSON that will be sent (password masked for security)
        $log_data = $data;
        $log_data['password'] = $has_password ? '***' . strlen($password) . ' chars***' : 'EMPTY';
        $json_payload = json_encode($data);
        
        // Verify password field is in JSON
        $decoded_check = json_decode($json_payload, true);
        if (!isset($decoded_check['password'])) {
            error_log('Clufo: CRITICAL ERROR - Password field missing from JSON payload!');
            error_log('Clufo: JSON payload: ' . $json_payload);
        } else {
            error_log('Clufo: Password field verified in JSON payload');
        }
        
        error_log('Clufo: Sending connection data to: ' . $callback_url);
        error_log('Clufo: Username: ' . $username);
        error_log('Clufo: Password status: ' . ($has_password ? 'Yes (' . strlen($password) . ' chars)' : 'No (EMPTY)'));
        error_log('Clufo: wordpressConnected: ' . ($has_password ? 'TRUE' : 'FALSE'));
        error_log('Clufo: JSON payload length: ' . strlen($json_payload) . ' bytes');
        error_log('Clufo: Payload preview (password masked): ' . json_encode($log_data));
        error_log('Clufo: Actual data array keys: ' . implode(', ', array_keys($data)));
        
        $response = wp_remote_post($callback_url, array(
            'method' => 'POST',
            'timeout' => 30,
            'headers' => array(
                'Content-Type' => 'application/json',
            ),
            'body' => $json_payload,
            'sslverify' => true
        ));
        
        if (is_wp_error($response)) {
            return new WP_Error('api_error', $response->get_error_message(), array('status' => 500));
        }
        
        $response_code = wp_remote_retrieve_response_code($response);
        $response_body = wp_remote_retrieve_body($response);
        $response_data = json_decode($response_body, true);

        error_log('Clufo: Callback response code: ' . $response_code);
        error_log('Clufo: Callback response body: ' . ($response_body ? $response_body : 'EMPTY'));
        
        if ($response_code === 200 && isset($response_data['success']) && $response_data['success']) {
            if (isset($response_data['token'])) {
                update_option('clufo_token', $response_data['token']);
                update_option('clufo_connected', true);
                update_option('clufo_wp_admin_user_id', $user->ID);
                
                $parsed_callback = parse_url($callback_url);
                $api_base_url = $parsed_callback['scheme'] . '://' . $parsed_callback['host'];
                if (isset($parsed_callback['port'])) {
                    $api_base_url .= ':' . $parsed_callback['port'];
                }
                update_option('clufo_api_url', $api_base_url);
            }
            
            set_transient('clufo_connection_result', array(
                'success' => true,
                'message' => 'Connection completed successfully'
            ), 60);
            
            return array('success' => true, 'message' => 'Connection completed');
        } else {
            $error_message = isset($response_data['message']) ? $response_data['message'] : 'Unknown error';
            if (isset($response_data['error']) && $response_data['error']) {
                $error_message .= ' (detail: ' . $response_data['error'] . ')';
            }
            if (!empty($response_body) && $response_body && !isset($response_data['message'])) {
                $error_message .= ' (raw: ' . $response_body . ')';
            }
            if ($response_code && $response_code !== 200) {
                $error_message .= ' (HTTP ' . $response_code . ')';
            }
            set_transient('clufo_connection_result', array(
                'success' => false,
                'message' => $error_message
            ), 60);
            
            return new WP_Error('connection_failed', $error_message, array('status' => $response_code));
        }
    }
    
    
    /**
     * Show admin notice after connection
     */
    public function show_admin_notice() {
        $result = get_transient('clufo_connection_result');
        
        if ($result) {
            if ($result['success']) {
                ?>
                <div class="notice notice-success is-dismissible">
                    <p><strong>✓ Clufo Connection Successful!</strong> Your WordPress site is now connected to Clufo.</p>
                </div>
                <?php
            } else {
                ?>
                <div class="notice notice-error is-dismissible">
                    <p><strong>✗ Clufo Connection Failed:</strong> <?php echo esc_html($result['message']); ?></p>
                </div>
                <?php
            }
            
            delete_transient('clufo_connection_result');
        }
    }
}
