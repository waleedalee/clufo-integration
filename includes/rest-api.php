<?php
/**
 * REST API Endpoints
 * Provides REST API endpoints for Clufo integration
 */

if (!defined('ABSPATH')) {
    exit;
}

class Clufo_REST_API {
    
    /**
     * Register REST API routes
     */
    public static function register_routes() {
        register_rest_route('clufo/v1', '/store-token', array(
            'methods' => 'POST',
            'callback' => array(__CLASS__, 'store_token'),
            'permission_callback' => array(__CLASS__, 'check_permission'),
        ));
        
        register_rest_route('clufo/v1', '/get-token', array(
            'methods' => 'GET',
            'callback' => array(__CLASS__, 'get_token'),
            'permission_callback' => array(__CLASS__, 'check_permission'),
        ));
        
        register_rest_route('clufo/v1', '/verify-token', array(
            'methods' => 'POST',
            'callback' => array(__CLASS__, 'verify_token'),
            'permission_callback' => array(__CLASS__, 'check_permission'),
        ));
        
        register_rest_route('clufo/v1', '/status', array(
            'methods' => 'GET',
            'callback' => array(__CLASS__, 'get_status'),
            'permission_callback' => array(__CLASS__, 'check_permission'),
        ));
        
        // Auto-login endpoint for iframe embedding
        register_rest_route('clufo/api/v1', '/auto-login', array(
            'methods' => 'GET',
            'callback' => array(__CLASS__, 'auto_login'),
            'permission_callback' => '__return_true', // Public endpoint, but validates token
        ));
        
        // Store WordPress credentials for auto-login
        register_rest_route('clufo/v1', '/store-credentials', array(
            'methods' => 'POST',
            'callback' => array(__CLASS__, 'store_credentials'),
            'permission_callback' => array(__CLASS__, 'check_permission'),
        ));
        
        // Delete/clear token endpoint for disconnection
        register_rest_route('clufo/v1', '/delete-token', array(
            'methods' => 'DELETE',
            'callback' => array(__CLASS__, 'delete_token'),
            'permission_callback' => array(__CLASS__, 'check_permission'),
        ));
    }
    
    /**
     * Check if user has permission to access endpoints
     * Requires WordPress authentication (Application Password or logged in user)
     * 
     * @param WP_REST_Request $request Request object
     * @return bool|WP_Error True if permission granted, WP_Error otherwise
     */
    public static function check_permission($request) {
        // Check if user is authenticated via Application Password or logged in
        $user = wp_get_current_user();
        
        if (!$user || $user->ID === 0) {
            // Try to authenticate via Basic Auth (for REST API calls from Clufo)
            $auth_header = $request->get_header('Authorization');
            if ($auth_header && strpos($auth_header, 'Basic ') === 0) {
                $credentials = base64_decode(substr($auth_header, 6));
                list($username, $password) = explode(':', $credentials, 2);
                
                // Authenticate user
                $user = wp_authenticate($username, $password);
                if (!is_wp_error($user)) {
                    wp_set_current_user($user->ID);
                    // Check if user has manage_options capability (admin)
                    if (current_user_can('manage_options')) {
                        return true;
                    }
                }
            }
            
            return new WP_Error(
                'rest_forbidden',
                __('You must be authenticated to access this endpoint.', 'clufo-integration'),
                array('status' => 401)
            );
        }
        
        // Check if user has manage_options capability (admin)
        if (!current_user_can('manage_options')) {
            return new WP_Error(
                'rest_forbidden',
                __('You do not have permission to access this endpoint.', 'clufo-integration'),
                array('status' => 403)
            );
        }
        
        return true;
    }
    
    /**
     * Store Clufo JWT token
     * 
     * @param WP_REST_Request $request Request object
     * @return WP_REST_Response|WP_Error Response object
     */
    public static function store_token($request) {
        $token = $request->get_param('token');
        
        if (empty($token)) {
            return new WP_Error(
                'missing_token',
                __('Token parameter is required.', 'clufo-integration'),
                array('status' => 400)
            );
        }
        
        // Validate token format
        if (!Clufo_Token_Manager::validate_token_format($token)) {
            return new WP_Error(
                'invalid_token',
                __('Invalid token format.', 'clufo-integration'),
                array('status' => 400)
            );
        }
        
        // Store token
        $result = Clufo_Token_Manager::store_token($token);
        
        if ($result) {
            return new WP_REST_Response(array(
                'success' => true,
                'message' => __('Token stored successfully.', 'clufo-integration'),
                'connected' => true
            ), 200);
        } else {
            return new WP_Error(
                'store_failed',
                __('Failed to store token.', 'clufo-integration'),
                array('status' => 500)
            );
        }
    }
    
    /**
     * Get stored Clufo JWT token (masked for security)
     * 
     * @param WP_REST_Request $request Request object
     * @return WP_REST_Response Response object
     */
    public static function get_token($request) {
        $token = Clufo_Token_Manager::get_token();
        
        if ($token) {
            // Mask token for security (show first 10 and last 10 characters)
            $masked = substr($token, 0, 10) . '...' . substr($token, -10);
            
            return new WP_REST_Response(array(
                'success' => true,
                'has_token' => true,
                'token_masked' => $masked,
                'token_length' => strlen($token)
            ), 200);
        } else {
            return new WP_REST_Response(array(
                'success' => true,
                'has_token' => false,
                'message' => __('No token stored.', 'clufo-integration')
            ), 200);
        }
    }
    
    /**
     * Verify token validity
     * 
     * @param WP_REST_Request $request Request object
     * @return WP_REST_Response Response object
     */
    public static function verify_token($request) {
        $token = Clufo_Token_Manager::get_token();
        
        if (!$token) {
            return new WP_REST_Response(array(
                'success' => false,
                'valid' => false,
                'message' => __('No token stored.', 'clufo-integration')
            ), 200);
        }
        
        // Basic validation (check format)
        $valid = Clufo_Token_Manager::validate_token_format($token);
        
        return new WP_REST_Response(array(
            'success' => true,
            'valid' => $valid,
            'message' => $valid ? __('Token is valid.', 'clufo-integration') : __('Token format is invalid.', 'clufo-integration')
        ), 200);
    }
    
    /**
     * Get connection status
     * 
     * @param WP_REST_Request $request Request object
     * @return WP_REST_Response Response object
     */
    public static function get_status($request) {
        $connected = Clufo_Token_Manager::is_connected();
        $has_token = Clufo_Token_Manager::has_token();
        
        return new WP_REST_Response(array(
            'success' => true,
            'connected' => $connected,
            'has_token' => $has_token
        ), 200);
    }
    
    /**
     * Auto-login endpoint for iframe embedding
     * Validates Clufo token and performs auto-login, then redirects to WordPress admin
     * 
     * @param WP_REST_Request $request Request object
     * @return void (redirects on success)
     */
    public static function auto_login($request) {
        $token = $request->get_param('token');
        
        if (empty($token)) {
            status_header(400);
            die('Token parameter is required');
        }
        
        // Verify token matches stored token
        $stored_token = Clufo_Token_Manager::get_token();
        
        if (!$stored_token || $stored_token !== $token) {
            status_header(401);
            die('Invalid or expired token');
        }
        
        // Get stored WordPress credentials from options
        $wp_username = get_option('clufo_wp_username', '');
        $wp_password_encrypted = get_option('clufo_wp_password', '');
        
        // Check if user is already logged in
        if (is_user_logged_in()) {
            // User is already logged in, redirect to admin
            wp_safe_redirect(admin_url());
            exit;
        }
        
        // If credentials are stored, attempt auto-login
        if (!empty($wp_username) && !empty($wp_password_encrypted)) {
            // Decrypt password
            $wp_password = Clufo_Token_Manager::decrypt_password($wp_password_encrypted);
            
            // Attempt to login
            $user = wp_authenticate($wp_username, $wp_password);
            
            if (!is_wp_error($user)) {
                // Login successful
                wp_set_current_user($user->ID);
                wp_set_auth_cookie($user->ID, true); // Remember login
                do_action('wp_login', $user->user_login, $user);
                wp_safe_redirect(admin_url());
                exit;
            }
        }
        
        // If auto-login fails or credentials not stored, redirect to login page
        wp_safe_redirect(wp_login_url(admin_url()));
        exit;
    }
    
    /**
     * Store WordPress credentials for auto-login
     * POST /wp-json/clufo/v1/store-credentials
     * 
     * @param WP_REST_Request $request Request object
     * @return WP_REST_Response|WP_Error Response object
     */
    public static function store_credentials($request) {
        $username = $request->get_param('username');
        $password = $request->get_param('password');
        
        if (empty($username) || empty($password)) {
            return new WP_Error(
                'missing_credentials',
                __('Username and password are required.', 'clufo-integration'),
                array('status' => 400)
            );
        }
        
        // Encrypt and store credentials
        $encrypted_password = Clufo_Token_Manager::encrypt_password($password);
        update_option('clufo_wp_username', $username);
        update_option('clufo_wp_password', $encrypted_password);
        
        return new WP_REST_Response(array(
            'success' => true,
            'message' => __('Credentials stored successfully.', 'clufo-integration')
        ), 200);
    }
    
    /**
     * Delete/clear token and credentials
     * DELETE /wp-json/clufo/v1/delete-token
     * 
     * @param WP_REST_Request $request Request object
     * @return WP_REST_Response Response object
     */
    public static function delete_token($request) {
        // Delete token
        $token_deleted = Clufo_Token_Manager::delete_token();
        
        // Also delete stored credentials
        delete_option('clufo_wp_username');
        delete_option('clufo_wp_password');
        
        return new WP_REST_Response(array(
            'success' => true,
            'message' => __('Token and credentials deleted successfully.', 'clufo-integration'),
            'token_deleted' => $token_deleted
        ), 200);
    }
}

