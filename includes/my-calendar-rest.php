<?php
/**
 * My Calendar REST API Endpoints (Clufo -> WordPress)
 *
 * Implements CRUD endpoints used by Clufo backend to keep the My Calendar (free) plugin in sync.
 *
 * Routes:
 * - POST   /wp-json/clufo/api/v1/my-calendar-events           (create)
 * - POST   /wp-json/clufo/api/v1/my-calendar-events/{id}      (update)
 * - DELETE /wp-json/clufo/api/v1/my-calendar-events/{id}      (delete)
 */

if (!defined('ABSPATH')) {
    exit;
}

class Clufo_My_Calendar_REST {

    const NS = 'clufo/api/v1';
    const META_TABLE_SUFFIX = 'clufo_my_calendar_meta';
    const GAME_DETAILS_MARKER_START = '<!-- clufo:game-details:start -->';
    const GAME_DETAILS_MARKER_END = '<!-- clufo:game-details:end -->';

    public static function init() {
        add_action('rest_api_init', array(__CLASS__, 'register_routes'));
    }

    public static function register_routes() {
        register_rest_route(self::NS, '/my-calendar-events', array(
            'methods'             => 'POST',
            'callback'            => array(__CLASS__, 'create_event'),
            'permission_callback' => array(__CLASS__, 'check_permission'),
        ));

        register_rest_route(self::NS, '/my-calendar-events/(?P<id>[\d]+)', array(
            'methods'             => 'POST',
            'callback'            => array(__CLASS__, 'update_event'),
            'permission_callback' => array(__CLASS__, 'check_permission'),
        ));

        register_rest_route(self::NS, '/my-calendar-events/(?P<id>[\d]+)', array(
            'methods'             => 'DELETE',
            'callback'            => array(__CLASS__, 'delete_event'),
            'permission_callback' => array(__CLASS__, 'check_permission'),
        ));
    }

    /**
     * Require WordPress authentication and manage_options.
     *
     * Note: In typical setups, Application Password Basic Auth is processed by WP core
     * before permission callbacks, so wp_get_current_user() will already be set.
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

    public static function create_event($request) {
        $payload = self::get_payload($request);
        if (is_wp_error($payload)) return $payload;

        global $wpdb;
        self::ensure_meta_table($wpdb);
        $tables = self::resolve_my_calendar_tables($wpdb);
        if (is_wp_error($tables)) return $tables;

        $event_table = $tables['event_table'];
        $occ_table = $tables['occurrence_table'];
        $rel_table = isset($tables['relationship_table']) ? $tables['relationship_table'] : null;

        $event_schema = self::get_table_schema($wpdb, $event_table);
        if (is_wp_error($event_schema)) return $event_schema;
        $occ_schema = self::get_table_schema($wpdb, $occ_table);
        if (is_wp_error($occ_schema)) return $occ_schema;

        // Extract & persist Clufo meta for game events (separate storage)
        $clufo_meta = self::extract_clufo_game_meta($payload);

        // 1) Insert main event record
        $event_data = self::build_event_row($event_schema, $payload, array('mode' => 'insert'));
        $insert_event = $wpdb->insert($event_table, $event_data, self::formats_for($event_schema, $event_data));
        if ($insert_event === false) {
            return new WP_Error('mc_event_insert_failed', $wpdb->last_error ?: 'Event insert failed', array(
                'status' => 500,
                'table'  => $event_table,
            ));
        }
        $event_id = (int) $wpdb->insert_id;

        // Store meta AFTER event id exists
        if (!empty($clufo_meta)) {
            self::upsert_meta_bulk($wpdb, $event_id, $clufo_meta);
        }

        // 2) Insert linked occurrence record (so it appears in admin lists)
        $occ_data = self::build_occurrence_row($occ_schema, $payload, $event_id, array('mode' => 'insert'));
        $insert_occ = $wpdb->insert($occ_table, $occ_data, self::formats_for($occ_schema, $occ_data));
        if ($insert_occ === false) {
            // Rollback event row best-effort
            $event_id_col = self::get_id_column($event_schema);
            $wpdb->delete($event_table, array($event_id_col => $event_id), array('%d'));
            self::delete_all_meta($wpdb, $event_id);
            return new WP_Error('mc_occ_insert_failed', $wpdb->last_error ?: 'Occurrence insert failed', array(
                'status' => 500,
                'table'  => $occ_table,
            ));
        }
        $occur_id = (int) $wpdb->insert_id;

        // 3) Optional: insert category relationship if table exists
        $rel_row = null;
        if ($rel_table) {
            $rel_schema = self::get_table_schema($wpdb, $rel_table);
            if (!is_wp_error($rel_schema)) {
                $category_id = self::resolve_category_id_for_payload($wpdb, $payload, $rel_schema);
                $rel_data = array();
                if (isset($rel_schema['columns']['event_id'])) $rel_data['event_id'] = $event_id;
                if (isset($rel_schema['columns']['category_id'])) $rel_data['category_id'] = (int) $category_id;
                if (!empty($rel_data)) {
                    $wpdb->insert($rel_table, $rel_data, self::formats_for($rel_schema, $rel_data));
                    $rel_id = (int) $wpdb->insert_id;
                    $rel_id_col = self::get_id_column($rel_schema);
                    if ($rel_id > 0) {
                        $rel_row = $wpdb->get_row(
                            $wpdb->prepare("SELECT * FROM {$rel_table} WHERE {$rel_id_col} = %d", $rel_id),
                            ARRAY_A
                        );
                    }
                }
            }
        }

        $event_id_col = self::get_id_column($event_schema);
        $event_row = $wpdb->get_row(
            $wpdb->prepare("SELECT * FROM {$event_table} WHERE {$event_id_col} = %d", $event_id),
            ARRAY_A
        );
        $occ_id_col = self::get_id_column($occ_schema);
        $occ_row = $wpdb->get_row(
            $wpdb->prepare("SELECT * FROM {$occ_table} WHERE {$occ_id_col} = %d", $occur_id),
            ARRAY_A
        );

        return new WP_REST_Response(array(
            'success'    => true,
            'id'         => $event_id,   // Clufo will store the My Calendar EVENT id
            'occur_id'   => $occur_id,
            'event'      => $event_row,
            'occurrence' => $occ_row,
            'relationship' => $rel_row,
            'meta'       => $clufo_meta,
            'tables'     => array(
                'event'      => $event_table,
                'occurrence' => $occ_table
            )
        ), 201);
    }

    public static function update_event($request) {
        $payload = self::get_payload($request);
        if (is_wp_error($payload)) return $payload;

        global $wpdb;
        self::ensure_meta_table($wpdb);
        $id = (int) $request['id'];
        if ($id <= 0) {
            return new WP_Error('invalid_id', 'Invalid event id', array('status' => 400));
        }

        $tables = self::resolve_my_calendar_tables($wpdb);
        if (is_wp_error($tables)) return $tables;
        $event_table = $tables['event_table'];
        $occ_table = $tables['occurrence_table'];
        $rel_table = isset($tables['relationship_table']) ? $tables['relationship_table'] : null;

        $event_schema = self::get_table_schema($wpdb, $event_table);
        if (is_wp_error($event_schema)) return $event_schema;
        $occ_schema = self::get_table_schema($wpdb, $occ_table);
        if (is_wp_error($occ_schema)) return $occ_schema;

        // Accept either event_id or occur_id:
        $event_id = self::resolve_event_id_from_any_id($wpdb, $event_schema, $occ_schema, $event_table, $occ_table, $id);
        if (is_wp_error($event_id)) return $event_id;
        $event_id = (int) $event_id;

        // Upsert game meta (separate storage)
        $clufo_meta = self::extract_clufo_game_meta($payload);
        if (!empty($clufo_meta)) {
            self::upsert_meta_bulk($wpdb, $event_id, $clufo_meta);
        }

        $event_id_col = self::get_id_column($event_schema);
        $event_data = self::build_event_row($event_schema, $payload, array('mode' => 'update'));
        if (!empty($event_data)) {
            $updated = $wpdb->update(
                $event_table,
                $event_data,
                array($event_id_col => $event_id),
                self::formats_for($event_schema, $event_data),
                array('%d')
            );
            if ($updated === false) {
                return new WP_Error('mc_event_update_failed', $wpdb->last_error ?: 'Event update failed', array(
                    'status' => 500,
                    'table'  => $event_table,
                    'id'     => $event_id,
                ));
            }
        }

        // Update first occurrence for this event
        $occ_event_fk = self::pick_col($occ_schema['columns'], array('occur_event_id', 'event_id'));
        $occ_id_col = self::get_id_column($occ_schema);
        $occur_id = $wpdb->get_var(
            $wpdb->prepare("SELECT {$occ_id_col} FROM {$occ_table} WHERE {$occ_event_fk} = %d ORDER BY {$occ_id_col} ASC LIMIT 1", $event_id)
        );
        if ($occur_id) {
            $occ_data = self::build_occurrence_row($occ_schema, $payload, $event_id, array('mode' => 'update'));
            if (!empty($occ_data)) {
                $occ_updated = $wpdb->update(
                    $occ_table,
                    $occ_data,
                    array($occ_id_col => (int) $occur_id),
                    self::formats_for($occ_schema, $occ_data),
                    array('%d')
                );
                if ($occ_updated === false) {
                    return new WP_Error('mc_occ_update_failed', $wpdb->last_error ?: 'Occurrence update failed', array(
                        'status' => 500,
                        'table'  => $occ_table,
                        'id'     => (int) $occur_id,
                    ));
                }
            }
        }

        // Ensure category relationship exists (best-effort)
        if ($rel_table) {
            // Remove existing relationships and re-add default
            $wpdb->query($wpdb->prepare("DELETE FROM {$rel_table} WHERE event_id = %d", $event_id));
            $rel_schema = self::get_table_schema($wpdb, $rel_table);
            if (!is_wp_error($rel_schema)) {
                $category_id = self::resolve_category_id_for_payload($wpdb, $payload, $rel_schema);
                $rel_data = array();
                if (isset($rel_schema['columns']['event_id'])) $rel_data['event_id'] = $event_id;
                if (isset($rel_schema['columns']['category_id'])) $rel_data['category_id'] = (int) $category_id;
                if (!empty($rel_data)) {
                    $wpdb->insert($rel_table, $rel_data, self::formats_for($rel_schema, $rel_data));
                }
            }
        }

        $event_row = $wpdb->get_row(
            $wpdb->prepare("SELECT * FROM {$event_table} WHERE {$event_id_col} = %d", $event_id),
            ARRAY_A
        );

        return new WP_REST_Response(array(
            'success' => true,
            'id'      => $event_id,
            'event'   => $event_row,
            'meta'    => $clufo_meta,
        ), 200);
    }

    public static function delete_event($request) {
        global $wpdb;
        self::ensure_meta_table($wpdb);
        $id = (int) $request['id'];
        if ($id <= 0) {
            return new WP_Error('invalid_id', 'Invalid event id', array('status' => 400));
        }

        $tables = self::resolve_my_calendar_tables($wpdb);
        if (is_wp_error($tables)) return $tables;
        $event_table = $tables['event_table'];
        $occ_table = $tables['occurrence_table'];

        $event_schema = self::get_table_schema($wpdb, $event_table);
        if (is_wp_error($event_schema)) return $event_schema;
        $occ_schema = self::get_table_schema($wpdb, $occ_table);
        if (is_wp_error($occ_schema)) return $occ_schema;

        $event_id = self::resolve_event_id_from_any_id($wpdb, $event_schema, $occ_schema, $event_table, $occ_table, $id);
        if (is_wp_error($event_id)) return $event_id;
        $event_id = (int) $event_id;

        $event_id_col = self::get_id_column($event_schema);
        $occ_id_col = self::get_id_column($occ_schema);
        $occ_event_fk = self::pick_col($occ_schema['columns'], array('occur_event_id', 'event_id'));

        // Delete occurrences first
        $wpdb->query($wpdb->prepare("DELETE FROM {$occ_table} WHERE {$occ_event_fk} = %d", $event_id));
        // Delete category relationships (if present)
        if ($rel_table) {
            $wpdb->query($wpdb->prepare("DELETE FROM {$rel_table} WHERE event_id = %d", $event_id));
        }
        // Delete stored meta
        self::delete_all_meta($wpdb, $event_id);
        // Delete event
        $deleted = $wpdb->delete($event_table, array($event_id_col => $event_id), array('%d'));

        if ($deleted === false) {
            return new WP_Error('mc_event_delete_failed', $wpdb->last_error ?: 'Delete failed', array('status' => 500));
        }
        if ($deleted === 0) {
            return new WP_Error('not_found', 'My Calendar event not found', array('status' => 404));
        }

        return new WP_REST_Response(array('success' => true, 'id' => $event_id), 200);
    }

    private static function meta_table_name($wpdb) {
        return $wpdb->prefix . self::META_TABLE_SUFFIX;
    }

    private static function ensure_meta_table($wpdb) {
        $table = self::meta_table_name($wpdb);
        $exists = $wpdb->get_var($wpdb->prepare("SHOW TABLES LIKE %s", $table));
        if ($exists) return;

        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        $charset_collate = $wpdb->get_charset_collate();
        $sql = "CREATE TABLE {$table} (
            id BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
            mc_event_id BIGINT(20) UNSIGNED NOT NULL,
            meta_key VARCHAR(191) NOT NULL,
            meta_value LONGTEXT NULL,
            updated_at DATETIME NOT NULL,
            PRIMARY KEY  (id),
            UNIQUE KEY mc_event_key (mc_event_id, meta_key),
            KEY meta_key (meta_key)
        ) {$charset_collate};";
        dbDelta($sql);
    }

    private static function upsert_meta_bulk($wpdb, $event_id, $meta) {
        if (!$event_id || empty($meta) || !is_array($meta)) return;
        $table = self::meta_table_name($wpdb);
        $now = current_time('mysql');
        foreach ($meta as $k => $v) {
            if ($v === null) continue;
            $wpdb->replace($table, array(
                'mc_event_id' => (int) $event_id,
                'meta_key' => (string) $k,
                'meta_value' => is_scalar($v) ? (string) $v : wp_json_encode($v),
                'updated_at' => $now
            ), array('%d', '%s', '%s', '%s'));
        }
    }

    private static function delete_all_meta($wpdb, $event_id) {
        if (!$event_id) return;
        $table = self::meta_table_name($wpdb);
        $wpdb->query($wpdb->prepare("DELETE FROM {$table} WHERE mc_event_id = %d", (int) $event_id));
    }

    private static function extract_clufo_game_meta($payload) {
        $eventType = isset($payload['eventType']) ? (string) $payload['eventType'] : '';
        $data = isset($payload['data']) && is_array($payload['data']) ? $payload['data'] : array();
        $hasGameTeams = isset($data['selectedGamesTeams']) && is_array($data['selectedGamesTeams']);

        if ($eventType !== 'game' && !$hasGameTeams) {
            return array();
        }

        $home = isset($data['selectedGamesTeams']['home']) && is_array($data['selectedGamesTeams']['home'])
            ? $data['selectedGamesTeams']['home']
            : array();
        $away = isset($data['selectedGamesTeams']['away']) && is_array($data['selectedGamesTeams']['away'])
            ? $data['selectedGamesTeams']['away']
            : array();

        $facilities = isset($data['facilities']) ? $data['facilities'] : null;
        if (is_array($facilities)) {
            $facilities = array_values(array_filter(array_map('strval', $facilities)));
        }

        return array(
            'clufo_event_type' => 'game',
            'clufo_category' => isset($payload['category']) ? (string) $payload['category'] : null,
            'game_type' => isset($data['gameType']) ? (string) $data['gameType'] : null,
            'field_number' => isset($data['fieldNumber']) ? (string) $data['fieldNumber'] : null,
            'facilities' => $facilities,
            'home_team_name' => isset($home['teamname']) ? (string) $home['teamname'] : null,
            'home_team_logo_url' => isset($home['teamlogo']) ? (string) $home['teamlogo'] : null,
            'away_team_name' => isset($away['teamname']) ? (string) $away['teamname'] : null,
            'away_team_logo_url' => isset($away['teamlogo']) ? (string) $away['teamlogo'] : null,
        );
    }

    private static function get_payload($request) {
        $payload = $request->get_json_params();
        if (!$payload || !is_array($payload)) {
            // Support form-encoded fallback
            $payload = $request->get_body_params();
        }
        if (!$payload || !is_array($payload)) {
            return new WP_Error('invalid_payload', 'Payload must be JSON object', array('status' => 400));
        }

        // Minimal validation
        if (empty($payload['title'])) {
            return new WP_Error('missing_title', 'title is required', array('status' => 400));
        }
        if (empty($payload['startAt']) || empty($payload['endAt'])) {
            return new WP_Error('missing_dates', 'startAt and endAt are required', array('status' => 400));
        }

        return $payload;
    }

    private static function get_events_table($wpdb) {
        // Backwards-compatible helper (not used as primary anymore)
        return $wpdb->prefix . 'my_calendar_events';
    }

    /**
     * Resolve My Calendar event/occurrence tables by inspecting available tables & columns.
     *
     * Some My Calendar versions name the occurrences table `my_calendar_events`, while the
     * event definition table may be `my_calendar_event` or similar. We detect by column prefixes:
     * - event table: has `event_...` columns (e.g. event_title)
     * - occurrence table: has `occur_...` columns (e.g. occur_begin)
     */
    private static function resolve_my_calendar_tables($wpdb) {
        $like = $wpdb->esc_like($wpdb->prefix . 'my_calendar_') . '%';
        $tables = $wpdb->get_col($wpdb->prepare("SHOW TABLES LIKE %s", $like));
        if (!is_array($tables) || count($tables) === 0) {
            return new WP_Error('mc_tables_missing', 'No My Calendar tables found', array('status' => 500));
        }

        $event_table = null;
        $occ_table = null;
        $rel_table = null;
        $best_event_score = -1;

        foreach ($tables as $t) {
            $cols = $wpdb->get_col("SHOW COLUMNS FROM {$t}", 0);
            if (!is_array($cols)) continue;

            // Relationship table: { relationship_id, event_id, category_id }
            if (
                in_array('relationship_id', $cols, true) &&
                in_array('event_id', $cols, true) &&
                in_array('category_id', $cols, true)
            ) {
                if (!$rel_table || stripos($t, 'category_relationships') !== false) {
                    $rel_table = $t;
                }
            }

            // Occurrence table should have occur_* columns (begin/end + FK)
            if (
                in_array('occur_begin', $cols, true) &&
                in_array('occur_end', $cols, true) &&
                in_array('occur_event_id', $cols, true)
            ) {
                if (!$occ_table || stripos($t, 'events') !== false) {
                    $occ_table = $t;
                }
            }

            // Event definition table: must have event_title to avoid picking relationship tables.
            $has_event_title = in_array('event_title', $cols, true);
            if ($has_event_title) {
                $score = 0;
                if (in_array('event_id', $cols, true)) $score += 2;
                if (in_array('event_desc', $cols, true) || in_array('event_description', $cols, true) || in_array('event_details', $cols, true)) $score += 3;
                if (in_array('event_author', $cols, true)) $score += 1;
                if (in_array('event_status', $cols, true)) $score += 1;

                $lower = strtolower($t);
                if (strpos($lower, 'relationship') !== false) $score -= 10;
                if (strpos($lower, 'category') !== false && !in_array('event_desc', $cols, true)) $score -= 3;

                if ($score > $best_event_score) {
                    $best_event_score = $score;
                    $event_table = $t;
                }
            }
        }

        // Fallbacks
        if (!$event_table) {
            // Common schema name for the event definition table
            $candidate = $wpdb->prefix . 'my_calendar';
            $exists = $wpdb->get_var($wpdb->prepare("SHOW TABLES LIKE %s", $candidate));
            if ($exists) $event_table = $candidate;
        }
        if (!$occ_table) {
            // Common schema name for the occurrences table
            $candidate = $wpdb->prefix . 'my_calendar_events';
            $exists = $wpdb->get_var($wpdb->prepare("SHOW TABLES LIKE %s", $candidate));
            if ($exists) $occ_table = $candidate;
        }

        if (!$event_table || !$occ_table) {
            return new WP_Error('mc_tables_unresolved', 'Could not resolve My Calendar event/occurrence tables', array(
                'status' => 500,
                'found'  => $tables,
                'event_table' => $event_table,
                'occurrence_table' => $occ_table,
                'relationship_table' => $rel_table,
            ));
        }

        return array(
            'event_table' => $event_table,
            'occurrence_table' => $occ_table,
            'relationship_table' => $rel_table
        );
    }

    private static function resolve_event_id_from_any_id($wpdb, $event_schema, $occ_schema, $event_table, $occ_table, $id) {
        $event_id_col = self::get_id_column($event_schema);
        $exists = $wpdb->get_var($wpdb->prepare("SELECT {$event_id_col} FROM {$event_table} WHERE {$event_id_col} = %d", $id));
        if ($exists) return (int) $id;

        // treat as occurrence id -> map to event id
        $occ_id_col = self::get_id_column($occ_schema);
        $occ_event_fk = self::pick_col($occ_schema['columns'], array('occur_event_id', 'event_id'));
        if (!$occ_event_fk) {
            return new WP_Error('mc_schema_error', 'Occurrence table does not have occur_event_id', array('status' => 500));
        }

        $event_id = $wpdb->get_var(
            $wpdb->prepare("SELECT {$occ_event_fk} FROM {$occ_table} WHERE {$occ_id_col} = %d", $id)
        );
        if ($event_id) return (int) $event_id;

        return new WP_Error('not_found', 'My Calendar event not found', array('status' => 404));
    }

    private static function build_occurrence_row($schema, $payload, $event_id, $opts) {
        $columns = $schema['columns'];
        $mode = isset($opts['mode']) ? $opts['mode'] : 'insert';

        $start = self::parse_datetime($payload['startAt']);
        $end   = self::parse_datetime($payload['endAt']);
        if (!$start || !$end) {
            $start = new DateTime('now');
            $end   = new DateTime('now');
        }

        $col_event_fk = self::pick_col($columns, array('occur_event_id', 'event_id'));
        $col_begin_dt = self::pick_datetime_like($columns, array('occur_begin', 'occur_start', 'begin'));
        $col_end_dt   = self::pick_datetime_like($columns, array('occur_end', 'end'));
        $col_group    = self::pick_col($columns, array('occur_group_id', 'group_id'));

        $row = array();
        if ($col_event_fk) $row[$col_event_fk] = (int) $event_id;
        if ($col_begin_dt) $row[$col_begin_dt] = $start->format('Y-m-d H:i:s');
        if ($col_end_dt) $row[$col_end_dt] = $end->format('Y-m-d H:i:s');
        if ($col_group && $mode === 'insert') $row[$col_group] = 0;

        // Fill required NOT NULL columns on insert
        if ($mode === 'insert') {
            $id_col = self::get_id_column($schema);
            foreach ($columns as $name => $meta) {
                if ($name === $id_col) continue;
                $null = isset($meta['Null']) ? $meta['Null'] : 'YES';
                $default = array_key_exists('Default', $meta) ? $meta['Default'] : null;
                $extra = isset($meta['Extra']) ? $meta['Extra'] : '';

                if ($null === 'NO' && $default === null && stripos($extra, 'auto_increment') === false) {
                    if (!array_key_exists($name, $row)) {
                        $row[$name] = self::default_for_type(isset($meta['Type']) ? $meta['Type'] : 'varchar');
                    }
                }
            }
        }

        if ($mode === 'update') {
            foreach ($row as $k => $v) {
                if ($v === null) unset($row[$k]);
            }
        }

        return $row;
    }

    /**
     * @return array{columns: array<string,array>, table: string}
     */
    private static function get_table_schema($wpdb, $table) {
        $rows = $wpdb->get_results("SHOW COLUMNS FROM {$table}", ARRAY_A);
        if (!is_array($rows) || count($rows) === 0) {
            return new WP_Error(
                'mc_table_missing',
                'My Calendar events table not found or inaccessible. Is the My Calendar plugin installed?',
                array('status' => 500, 'table' => $table)
            );
        }

        $cols = array();
        foreach ($rows as $r) {
            $field = $r['Field'];
            $cols[$field] = $r;
        }

        return array('table' => $table, 'columns' => $cols);
    }

    private static function get_id_column($schema) {
        foreach ($schema['columns'] as $name => $meta) {
            if (isset($meta['Key']) && $meta['Key'] === 'PRI') {
                return $name;
            }
        }
        if (isset($schema['columns']['event_id'])) return 'event_id';
        if (isset($schema['columns']['id'])) return 'id';
        // Fallback to first column
        return array_key_first($schema['columns']);
    }

    private static function build_event_row($schema, $payload, $opts) {
        $columns = $schema['columns'];
        $mode = isset($opts['mode']) ? $opts['mode'] : 'insert';

        $start = self::parse_datetime($payload['startAt']);
        $end   = self::parse_datetime($payload['endAt']);
        if (!$start || !$end) {
            // Let DB insert fail with better error if parsing is unexpected.
            $start = new DateTime('now');
            $end   = new DateTime('now');
        }

        $title = wp_strip_all_tags((string) $payload['title']);
        $description = isset($payload['description']) ? (string) $payload['description'] : '';
        $locationAddress = '';
        if (isset($payload['location']) && is_array($payload['location']) && isset($payload['location']['address'])) {
            $locationAddress = (string) $payload['location']['address'];
        } elseif (isset($payload['locationAddress'])) {
            $locationAddress = (string) $payload['locationAddress'];
        }

        // Append Game details block (for admin + frontend) if present.
        $game_meta = self::extract_clufo_game_meta($payload);
        if (!empty($game_meta)) {
            $description = self::merge_game_details_into_description($description, $game_meta);
        }

        // Column candidates
        $col_title = self::pick_col($columns, array('event_title', 'title', 'mc_title', 'event_name'));
        $col_desc  = self::pick_col($columns, array('event_desc', 'event_description', 'event_details', 'description', 'event_text'));

        // Prefer DATETIME columns for begin/end if available.
        $col_begin_dt = self::pick_datetime_like($columns, array('event_begin', 'event_start', 'begin', 'start'));
        $col_end_dt   = self::pick_datetime_like($columns, array('event_end', 'end'));

        $col_begin_date = self::pick_col($columns, array('event_begin', 'event_date', 'event_start', 'event_begin_date', 'event_start_date'));
        $col_begin_time = self::pick_col($columns, array('event_time', 'event_begin_time', 'event_start_time', 'event_starttime'));
        $col_end_date   = self::pick_col($columns, array('event_end', 'event_end_date'));
        $col_end_time   = self::pick_col($columns, array('event_endtime', 'event_end_time'));

        $col_location = self::pick_col($columns, array('event_location', 'event_label', 'event_address', 'location', 'event_host'));

        $col_author = self::pick_col($columns, array('event_author', 'event_host', 'event_user', 'event_author_id', 'event_user_id'));
        $col_category = self::pick_col($columns, array('event_category', 'category', 'event_cat', 'category_id', 'event_category_id'));
        $col_approved = self::pick_col($columns, array('event_approved', 'approved', 'event_status', 'status'));

        $row = array();

        if ($col_title && $title !== '') $row[$col_title] = $title;
        if ($col_desc !== null) $row[$col_desc] = $description;

        if ($col_begin_dt) $row[$col_begin_dt] = $start->format('Y-m-d H:i:s');
        if ($col_end_dt) $row[$col_end_dt] = $end->format('Y-m-d H:i:s');

        // If no datetime cols, fall back to separate date/time where present.
        if (!$col_begin_dt && $col_begin_date) $row[$col_begin_date] = $start->format('Y-m-d');
        if (!$col_begin_dt && $col_begin_time) $row[$col_begin_time] = $start->format('H:i:s');
        if (!$col_end_dt && $col_end_date) $row[$col_end_date] = $end->format('Y-m-d');
        if (!$col_end_dt && $col_end_time) $row[$col_end_time] = $end->format('H:i:s');

        if ($col_location && $locationAddress !== '') $row[$col_location] = $locationAddress;

        if ($col_author) $row[$col_author] = get_current_user_id();
        if ($col_approved) $row[$col_approved] = 1;

        if ($col_category && $mode === 'insert') {
            // Keep event table category column consistent with relationships
            global $wpdb;
            $row[$col_category] = self::resolve_category_id_for_payload($wpdb, $payload, $schema);
        }

        // Fill required (NOT NULL) columns with safe defaults on insert.
        if ($mode === 'insert') {
            $id_col = self::get_id_column($schema);
            foreach ($columns as $name => $meta) {
                if ($name === $id_col) continue;
                $null = isset($meta['Null']) ? $meta['Null'] : 'YES';
                $default = array_key_exists('Default', $meta) ? $meta['Default'] : null;
                $extra = isset($meta['Extra']) ? $meta['Extra'] : '';

                if ($null === 'NO' && $default === null && stripos($extra, 'auto_increment') === false) {
                    if (!array_key_exists($name, $row)) {
                        $row[$name] = self::default_for_type(isset($meta['Type']) ? $meta['Type'] : 'varchar');
                    }
                }
            }
        }

        // For update mode, avoid overwriting fields with empty defaults.
        if ($mode === 'update') {
            // Keep only explicitly set keys (title always present).
            // Remove nulls to avoid setting columns to NULL unintentionally.
            foreach ($row as $k => $v) {
                if ($v === null) unset($row[$k]);
            }
        }

        return $row;
    }

    private static function merge_game_details_into_description($description, $meta) {
        $base = (string) $description;
        $block = self::render_game_details_html($meta);
        if ($block === '') return $base;

        // Remove existing block if present (idempotent updates)
        $start = self::GAME_DETAILS_MARKER_START;
        $end = self::GAME_DETAILS_MARKER_END;
        $pattern = '/' . preg_quote($start, '/') . '.*?' . preg_quote($end, '/') . '/s';
        $base = preg_replace($pattern, '', $base);
        $base = trim($base);

        $merged = $base;
        if ($merged !== '') $merged .= "\n\n";
        $merged .= $start . "\n" . $block . "\n" . $end;
        return $merged;
    }

    private static function render_game_details_html($meta) {
        $homeName = isset($meta['home_team_name']) ? trim((string) $meta['home_team_name']) : '';
        $awayName = isset($meta['away_team_name']) ? trim((string) $meta['away_team_name']) : '';
        $homeLogo = isset($meta['home_team_logo_url']) ? trim((string) $meta['home_team_logo_url']) : '';
        $awayLogo = isset($meta['away_team_logo_url']) ? trim((string) $meta['away_team_logo_url']) : '';
        $fieldNumber = isset($meta['field_number']) ? trim((string) $meta['field_number']) : '';
        $gameType = isset($meta['game_type']) ? trim((string) $meta['game_type']) : '';
        $facilities = isset($meta['facilities']) ? $meta['facilities'] : null;

        $facilitiesText = '';
        if (is_array($facilities) && count($facilities) > 0) {
            $facilitiesText = implode(', ', array_map('sanitize_text_field', $facilities));
        } elseif (is_string($facilities) && $facilities !== '') {
            // In case it arrived already encoded
            $facilitiesText = sanitize_text_field($facilities);
        }

        $rows = array();

        $teamsHtml = '';
        if ($homeName !== '' || $awayName !== '' || $homeLogo !== '' || $awayLogo !== '') {
            $teamsHtml .= '<div style="display:flex;gap:16px;align-items:center;flex-wrap:wrap">';
            $teamsHtml .= self::team_html($homeName ?: 'Home', $homeLogo);
            $teamsHtml .= '<div style="font-weight:700">VS</div>';
            $teamsHtml .= self::team_html($awayName ?: 'Away', $awayLogo);
            $teamsHtml .= '</div>';
            $rows[] = $teamsHtml;
        }

        if ($fieldNumber !== '') $rows[] = '<div><strong>Field/Court:</strong> ' . esc_html($fieldNumber) . '</div>';
        if ($gameType !== '') $rows[] = '<div><strong>Game type:</strong> ' . esc_html($gameType) . '</div>';
        if ($facilitiesText !== '') $rows[] = '<div><strong>Facilities:</strong> ' . esc_html($facilitiesText) . '</div>';

        if (count($rows) === 0) return '';

        $html = '<h3>Game details</h3>' . "\n";
        $html .= implode("\n", $rows);
        return $html;
    }

    private static function team_html($name, $logoUrl) {
        $safeName = esc_html((string) $name);
        $html = '<div style="display:flex;gap:10px;align-items:center">';
        if ($logoUrl) {
            $html .= '<img alt="' . $safeName . '" src="' . esc_url($logoUrl) . '" style="width:48px;height:48px;object-fit:contain" />';
        }
        $html .= '<div style="font-weight:600">' . $safeName . '</div>';
        $html .= '</div>';
        return $html;
    }

    private static function parse_datetime($value) {
        try {
            if ($value instanceof DateTime) return $value;
            if (!is_string($value) || trim($value) === '') return null;
            return new DateTime($value);
        } catch (Exception $e) {
            return null;
        }
    }

    private static function pick_col($columns, $candidates) {
        foreach ($candidates as $c) {
            if (isset($columns[$c])) return $c;
        }
        return null;
    }

    private static function pick_datetime_like($columns, $nameCandidates) {
        // Prefer exact candidates with datetime-like type.
        foreach ($nameCandidates as $cand) {
            foreach ($columns as $name => $meta) {
                if ($name === $cand || stripos($name, $cand) !== false) {
                    $type = isset($meta['Type']) ? strtolower($meta['Type']) : '';
                    if (strpos($type, 'datetime') !== false || strpos($type, 'timestamp') !== false) {
                        return $name;
                    }
                }
            }
        }
        return null;
    }

    private static function default_for_type($type) {
        $t = strtolower((string) $type);
        if (strpos($t, 'int') !== false) return 0;
        if (strpos($t, 'decimal') !== false || strpos($t, 'float') !== false || strpos($t, 'double') !== false) return 0;
        if (strpos($t, 'datetime') !== false || strpos($t, 'timestamp') !== false) return gmdate('Y-m-d H:i:s');
        if (strpos($t, 'date') !== false) return gmdate('Y-m-d');
        if (strpos($t, 'time') !== false) return '00:00:00';
        return '';
    }

    private static function formats_for($schema, $data) {
        $formats = array();
        foreach ($data as $col => $val) {
            $type = isset($schema['columns'][$col]['Type']) ? strtolower($schema['columns'][$col]['Type']) : '';
            if (is_int($val) || strpos($type, 'int') !== false) {
                $formats[] = '%d';
            } elseif (is_float($val) || strpos($type, 'decimal') !== false || strpos($type, 'float') !== false || strpos($type, 'double') !== false) {
                $formats[] = '%f';
            } else {
                $formats[] = '%s';
            }
        }
        return $formats;
    }

    private static function resolve_default_category_id($schema) {
        // Common option names (best-effort).
        $opt = get_option('mc_default_category', null);
        if ($opt === null) $opt = get_option('mc_default_cat', null);
        if ($opt !== null && is_numeric($opt)) return (int) $opt;

        // Best-effort: try categories table if it exists.
        global $wpdb;
        $cat_table = $wpdb->prefix . 'my_calendar_categories';
        $cats = $wpdb->get_results("SHOW TABLES LIKE '{$cat_table}'");
        if (is_array($cats) && count($cats) > 0) {
            $id = $wpdb->get_var("SELECT category_id FROM {$cat_table} ORDER BY category_id ASC LIMIT 1");
            if ($id && is_numeric($id)) return (int) $id;
        }

        return 1;
    }

    private static function resolve_category_id_for_payload($wpdb, $payload, $schemaForFallback) {
        $eventType = isset($payload['eventType']) ? (string) $payload['eventType'] : '';
        $data = isset($payload['data']) && is_array($payload['data']) ? $payload['data'] : array();

        $isGame = ($eventType === 'game') || (isset($data['selectedGamesTeams']) && is_array($data['selectedGamesTeams']));
        if (!$isGame) {
            return self::resolve_default_category_id($schemaForFallback);
        }

        $gameCat = self::ensure_category_by_name($wpdb, 'Game');
        if (is_wp_error($gameCat) || !$gameCat) {
            // fallback to default category if we couldn't ensure Game category
            return self::resolve_default_category_id($schemaForFallback);
        }
        return (int) $gameCat;
    }

    /**
     * Ensure My Calendar category exists with the provided name (case-insensitive).
     * Returns category_id.
     */
    private static function ensure_category_by_name($wpdb, $name) {
        $table = $wpdb->prefix . 'my_calendar_categories';
        $exists = $wpdb->get_var($wpdb->prepare("SHOW TABLES LIKE %s", $table));
        if (!$exists) {
            return new WP_Error('mc_categories_missing', 'My Calendar categories table not found', array('status' => 500));
        }

        $schema = self::get_table_schema($wpdb, $table);
        if (is_wp_error($schema)) return $schema;

        $cols = $schema['columns'];
        $id_col = isset($cols['category_id']) ? 'category_id' : self::get_id_column($schema);
        $name_col = null;
        foreach (array('category_name', 'name', 'title', 'category') as $cand) {
            if (isset($cols[$cand])) { $name_col = $cand; break; }
        }
        if (!$name_col) {
            return new WP_Error('mc_categories_schema', 'Could not find category name column', array('status' => 500));
        }

        // Case-insensitive lookup
        $found = $wpdb->get_var(
            $wpdb->prepare(
                "SELECT {$id_col} FROM {$table} WHERE LOWER({$name_col}) = LOWER(%s) LIMIT 1",
                $name
            )
        );
        if ($found) return (int) $found;

        // Create new category with safe defaults for required columns
        $row = array();
        $row[$name_col] = (string) $name;

        foreach ($cols as $col => $meta) {
            if ($col === $id_col) continue;
            $null = isset($meta['Null']) ? $meta['Null'] : 'YES';
            $default = array_key_exists('Default', $meta) ? $meta['Default'] : null;
            $extra = isset($meta['Extra']) ? $meta['Extra'] : '';

            if ($null === 'NO' && $default === null && stripos($extra, 'auto_increment') === false) {
                if (!array_key_exists($col, $row)) {
                    // Reasonable defaults
                    if (strpos(strtolower($meta['Type']), 'int') !== false) {
                        $row[$col] = 0;
                    } else {
                        $row[$col] = '';
                    }
                }
            }
        }

        $ins = $wpdb->insert($table, $row, self::formats_for($schema, $row));
        if ($ins === false) {
            return new WP_Error('mc_category_create_failed', $wpdb->last_error ?: 'Failed to create category', array('status' => 500));
        }
        return (int) $wpdb->insert_id;
    }
}

Clufo_My_Calendar_REST::init();

