<?php
/**
 * Token Manager
 * Handles secure storage and retrieval of Clufo JWT tokens
 */

if (!defined('ABSPATH')) {
    exit;
}

class Clufo_Token_Manager {
    
    /**
     * Option name for storing token
     */
    const TOKEN_OPTION = 'clufo_token';
    
    /**
     * Option name for connection status
     */
    const CONNECTED_OPTION = 'clufo_connected';
    
    /**
     * Store Clufo JWT token
     * 
     * @param string $token JWT token to store
     * @return bool True on success, false on failure
     */
    public static function store_token($token) {
        if (empty($token)) {
            return false;
        }
        
        // Encrypt token before storing (optional - WordPress options are already somewhat secure)
        // For additional security, you could use WordPress's built-in encryption
        $encrypted_token = self::encrypt_token($token);
        
        $result = update_option(self::TOKEN_OPTION, $encrypted_token);
        
        if ($result) {
            update_option(self::CONNECTED_OPTION, true);
        }
        
        return $result;
    }
    
    /**
     * Retrieve Clufo JWT token
     * 
     * @return string|false Token on success, false on failure
     */
    public static function get_token() {
        $encrypted_token = get_option(self::TOKEN_OPTION, '');
        
        if (empty($encrypted_token)) {
            return false;
        }
        
        return self::decrypt_token($encrypted_token);
    }
    
    /**
     * Verify token exists and is valid
     * 
     * @return bool True if token exists and is valid
     */
    public static function has_token() {
        $token = self::get_token();
        return !empty($token);
    }
    
    /**
     * Delete stored token
     * 
     * @return bool True on success, false on failure
     */
    public static function delete_token() {
        $result = delete_option(self::TOKEN_OPTION);
        update_option(self::CONNECTED_OPTION, false);
        return $result;
    }
    
    /**
     * Get connection status
     * 
     * @return bool True if connected
     */
    public static function is_connected() {
        return (bool) get_option(self::CONNECTED_OPTION, false);
    }
    
    /**
     * Encrypt token (simple base64 encoding for basic obfuscation)
     * For production, consider using WordPress's built-in encryption functions
     * 
     * @param string $token Plain token
     * @return string Encrypted token
     */
    private static function encrypt_token($token) {
        // Use WordPress's built-in encryption if available
        if (function_exists('wp_salt')) {
            $key = wp_salt('auth');
            $iv = openssl_random_pseudo_bytes(openssl_cipher_iv_length('aes-256-cbc'));
            $encrypted = openssl_encrypt($token, 'aes-256-cbc', $key, 0, $iv);
            return base64_encode($iv . $encrypted);
        }
        
        // Fallback to simple base64 encoding (not secure, but better than plain text)
        return base64_encode($token);
    }
    
    /**
     * Decrypt token
     * 
     * @param string $encrypted_token Encrypted token
     * @return string Decrypted token
     */
    private static function decrypt_token($encrypted_token) {
        if (function_exists('wp_salt')) {
            $key = wp_salt('auth');
            $data = base64_decode($encrypted_token);
            $iv_length = openssl_cipher_iv_length('aes-256-cbc');
            $iv = substr($data, 0, $iv_length);
            $encrypted = substr($data, $iv_length);
            return openssl_decrypt($encrypted, 'aes-256-cbc', $key, 0, $iv);
        }
        
        // Fallback
        return base64_decode($encrypted_token);
    }
    
    /**
     * Validate token format (basic JWT validation)
     * 
     * @param string $token Token to validate
     * @return bool True if token appears valid
     */
    public static function validate_token_format($token) {
        // JWT tokens have 3 parts separated by dots
        $parts = explode('.', $token);
        return count($parts) === 3;
    }
    
    /**
     * Encrypt password for storage
     * 
     * @param string $password Plain password
     * @return string Encrypted password
     */
    public static function encrypt_password($password) {
        if (function_exists('wp_salt')) {
            $key = wp_salt('auth');
            $iv = openssl_random_pseudo_bytes(openssl_cipher_iv_length('aes-256-cbc'));
            $encrypted = openssl_encrypt($password, 'aes-256-cbc', $key, 0, $iv);
            return base64_encode($iv . $encrypted);
        }
        return base64_encode($password);
    }
    
    /**
     * Decrypt password
     * 
     * @param string $encrypted_password Encrypted password
     * @return string Decrypted password
     */
    public static function decrypt_password($encrypted_password) {
        if (function_exists('wp_salt')) {
            $key = wp_salt('auth');
            $data = base64_decode($encrypted_password);
            $iv_length = openssl_cipher_iv_length('aes-256-cbc');
            $iv = substr($data, 0, $iv_length);
            $encrypted = substr($data, $iv_length);
            return openssl_decrypt($encrypted, 'aes-256-cbc', $key, 0, $iv);
        }
        return base64_decode($encrypted_password);
    }
}

