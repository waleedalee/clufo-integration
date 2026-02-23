<?php
/**
 * WP v2 Proxy (Clufo -> WordPress core REST)
 *
 * Exposes a stable Clufo namespace and forwards requests to WordPress core REST API:
 *   /wp-json/clufo/api/v1/<resource>[/{id}]  ->  /wp-json/wp/v2/<resource>[/{id}]
 *
 * This restores the existing Clufo backend integrations which call /clufo/api/v1.
 */
if (!defined('ABSPATH')) {
    exit;
}

class Clufo_WP_V2_Proxy {
    const NS = 'clufo/api/v1';

    // Only proxy resources we explicitly allow.
    // Add more when needed.
    const ALLOWED_RESOURCES = array(
        'posts',
        'pages',
        'categories',
        'tags',
        'media',
    );

    public static function init() {
        add_action('rest_api_init', array(__CLASS__, 'register_routes'));
    }

    public static function register_routes() {
        // List / Create
        register_rest_route(self::NS, '/(?P<resource>[a-z0-9\\-]+)', array(
            'methods'             => array('GET', 'POST'),
            'callback'            => array(__CLASS__, 'handle_collection'),
            'permission_callback' => array(__CLASS__, 'check_permission'),
            'args'                => array(
                'resource' => array(
                    'required' => true,
                ),
            ),
        ));

        // Update / Delete
        register_rest_route(self::NS, '/(?P<resource>[a-z0-9\\-]+)/(?P<id>[\\d]+)', array(
            'methods'             => array('POST', 'DELETE', 'GET'),
            'callback'            => array(__CLASS__, 'handle_item'),
            'permission_callback' => array(__CLASS__, 'check_permission'),
            'args'                => array(
                'resource' => array('required' => true),
                'id'       => array('required' => true),
            ),
        ));
    }

    /**
     * Require WordPress authentication and manage_options.
     * Mirrors our other endpoints (e.g., My Calendar sync).
     */
    public static function check_permission($request) {
        $user = wp_get_current_user();
        if ($user && $user->ID) {
            return current_user_can('manage_options');
        }

        // Fallback: attempt Basic Auth manually (may work for regular passwords).
        $auth = $request->get_header('authorization');
        if ($auth && stripos($auth, 'basic ') === 0) {
            $decoded = base64_decode(trim(substr($auth, 6)));
            if ($decoded && strpos($decoded, ':') !== false) {
                list($username, $password) = explode(':', $decoded, 2);
                if ($username && $password) {
                    // Allow regular password auth for this request if server bypasses app password auth.
                    add_filter('application_password_is_api_request', '__return_false', 999);
                    $authed = wp_authenticate($username, $password);
                    if (!is_wp_error($authed) && $authed && $authed->ID) {
                        wp_set_current_user($authed->ID);
                        return current_user_can('manage_options');
                    }
                }
            }
        }

        return new WP_Error(
            'rest_forbidden',
            __('You must be authenticated to access this endpoint.', 'clufo-integration'),
            array('status' => 401)
        );
    }

    public static function handle_collection($request) {
        $resource = self::normalize_resource((string) $request['resource']);
        if (is_wp_error($resource)) return $resource;

        $method = $request->get_method();
        $route = '/wp/v2/' . $resource;

        return self::forward_to_wp_v2($request, $method, $route, array(
            'resource' => $resource,
            'is_item'  => false,
        ));
    }

    public static function handle_item($request) {
        $resource = self::normalize_resource((string) $request['resource']);
        if (is_wp_error($resource)) return $resource;

        $id = (int) $request['id'];
        if ($id <= 0) {
            return new WP_Error('invalid_id', 'Invalid id', array('status' => 400));
        }

        $method = $request->get_method();
        $route = '/wp/v2/' . $resource . '/' . $id;

        return self::forward_to_wp_v2($request, $method, $route, array(
            'resource' => $resource,
            'is_item'  => true,
            'id'       => $id,
        ));
    }

    private static function normalize_resource($resource) {
        $r = strtolower(trim($resource));
        if ($r === 'category') $r = 'categories';
        if ($r === 'tag') $r = 'tags';

        if (!in_array($r, self::ALLOWED_RESOURCES, true)) {
            return new WP_Error('invalid_resource', 'Resource not allowed', array(
                'status' => 400,
                'resource' => $r,
                'allowed' => self::ALLOWED_RESOURCES,
            ));
        }
        return $r;
    }

    /**
     * Forward request to WP core REST API using internal dispatch (no HTTP hop).
     */
    private static function forward_to_wp_v2($originalRequest, $method, $route, $context) {
        $req = new WP_REST_Request($method, $route);

        // Query params
        $req->set_query_params($originalRequest->get_query_params());

        // Body: support JSON and form fields.
        $json = $originalRequest->get_json_params();
        $body = is_array($json) ? $json : $originalRequest->get_body_params();
        if (!is_array($body)) $body = array();

        // Normalize payload for compatibility with existing Clufo frontend/backends.
        $body = self::normalize_payload($context['resource'], $body);

        if ($method === 'POST' || $method === 'PUT' || $method === 'PATCH') {
            $req->set_body_params($body);
        }

        // Dispatch internally
        $response = rest_do_request($req);

        if (is_wp_error($response)) {
            return $response;
        }

        /** @var WP_REST_Response $response */
        $status = method_exists($response, 'get_status') ? $response->get_status() : 200;
        $data = method_exists($response, 'get_data') ? $response->get_data() : $response;

        return new WP_REST_Response($data, $status);
    }

    /**
     * Map Clufo payload shapes to WP core expected params.
     */
    private static function normalize_payload($resource, $body) {
        if (!is_array($body)) return array();

        // Posts/pages: map category[] -> categories
        if ($resource === 'posts' || $resource === 'pages') {
            if (isset($body['category[]']) && !isset($body['categories'])) {
                $raw = $body['category[]'];
                $cats = array();
                if (is_array($raw)) {
                    $cats = $raw;
                } elseif ($raw !== null && $raw !== '') {
                    $cats = array($raw);
                }
                $cats = array_values(array_filter(array_map('intval', $cats)));
                $body['categories'] = $cats;
                unset($body['category[]']);
            }

            // content may be JSON string from the app; if so, use it as-is (WP will store raw).
            // If you want HTML only, convert in the app before sending.
            if (isset($body['content']) && is_string($body['content'])) {
                // If content is JSON object string, keep but do not double-encode.
                $trim = trim($body['content']);
                if ($trim !== '' && ($trim[0] === '{' || $trim[0] === '[')) {
                    // leave as-is
                }
            }
        }

        // Categories/tags: accept `name`, `slug`, `description` as-is.
        return $body;
    }
}

Clufo_WP_V2_Proxy::init();

