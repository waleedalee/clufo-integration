<?php
/**
 * Member Webhook (SureForms)
 *
 * Intercepts SureForms submissions and forwards member data to Clufo API.
 */

if (!defined('ABSPATH')) {
    exit;
}

class Clufo_Member_Webhook {

    const SUREFORMS_ROUTE_FRAGMENT = '/sureforms/v1/submit-form';
    const DEDUPE_TTL_SECONDS = 60;
    const FILE_FIELD_KEY = 'srfm-upload-7942e9b2-lbl-UmVpc2VwYXNzLCBJRCAoVm9yZGVyc2VpdGUpKFLDvGNrc2VpdGUpLCBBdXNsw6RuZGVyYXVzd2Vpcw-upload';
    const FILE_FORM_FIELD = 'imageUrl';

    public function __construct() {
        add_filter('rest_pre_dispatch', array($this, 'handle_submission'), 10, 3);
    }

    /**
     * Intercept SureForms submissions and forward to Clufo API.
     */
    public function handle_submission($result, $server, $request) {
        $route = $request->get_route();

        if (strpos($route, self::SUREFORMS_ROUTE_FRAGMENT) === false) {
            return $result;
        }

        $data = $request->get_json_params();
        if (empty($data)) {
            $data = $request->get_body_params();
        }

        error_log('🔥 SureForms submission intercepted: ' . $route);
        error_log('📩 Raw SureForms submission: ' . print_r($data, true));

        $email = $data['srfm-email-0d526878-lbl-RW1haWw-email'] ?? '';
        if (!$email) {
            error_log('⚠️ No email found, skipping deduplication.');
        } else {
            $already_processed = get_transient('clufo_processed_' . md5($email));
            if ($already_processed) {
                error_log('⚠️ Skipping duplicate processing for email ' . $email);
                return $result;
            }
            set_transient('clufo_processed_' . md5($email), true, self::DEDUPE_TTL_SECONDS);
        }

        $payload = array(
            'firstName' => sanitize_text_field($data['srfm-input-c54f8783-lbl-Vm9ybmFtZQ-text-field'] ?? ''),
            'lastName' => sanitize_text_field($data['srfm-input-46244c50-lbl-TmFjaG5hbWU-nachname'] ?? ''),
            'gender' => sanitize_text_field($data['srfm-input-multi-choice-c8f7a3d5-lbl-R2VzY2hsZWNodA-geschlecht'] ?? ''),
            'birthday' => sanitize_text_field($data['srfm-datepicker-64cca24f-lbl-R2VidXJ0c2RhdHVt-date'] ?? ''),
            'nationality' => sanitize_text_field($data['srfm-input-669da064-lbl-TmF0aW9uYWxpdMOkdA-text-field-1'] ?? ''),
            'profession' => sanitize_text_field($data['srfm-input-be621e01-lbl-QmVydWYvTGVocmU-text-field-2'] ?? ''),
            'employerSchool' => sanitize_text_field($data['srfm-input-03dd1647-lbl-QXJiZWl0Z2ViZXIvU2NodWxl-arbeitgeber-schule'] ?? ''),
            'phone' => sanitize_text_field($data['srfm-phone-78158116-lbl-VGVsZWZvbg-phone-number'] ?? ''),
            'email' => sanitize_email($email),
            'corrAddr1' => sanitize_text_field($data['srfm-input-394c9d6a-lbl-U3RyYXNzZQ-text-field-3'] ?? ''),
            'corrZip' => sanitize_text_field($data['srfm-input-f8dc6366-lbl-UG9zdGxlaXR6YWhs-text-field-5'] ?? ''),
            'corrCity' => sanitize_text_field($data['srfm-input-9e7dd4cd-lbl-V29obm9ydA-text-field-6'] ?? ''),
            'corrCountry' => sanitize_text_field($data['srfm-dropdown-6-6f7bd528-lbl-TGFuZA-dropdown'] ?? ''),
            'subTeamId' => sanitize_text_field($data['srfm-dropdown-7-939d31bc-lbl-RWludHJpdHQgaW4gTWFubnNjaGFmdA-dropdown-1'] ?? ''),
            'clothingSize' => sanitize_text_field($data['srfm-dropdown-8-3f1387ad-lbl-S2xlaWRlcmdyw7Zzc2UgKGJlaSBKdW5pb3Jpbm5lbiB1bmQgSnVuaW9yZW4p-dropdown-2'] ?? ''),
            'fatherFirstName' => sanitize_text_field($data['srfm-input-da693f80-lbl-Vm9ybmFtZQ-text-field-10'] ?? ''),
            'fatherLastName' => sanitize_text_field($data['srfm-input-6aded886-lbl-TmFjaG5hbWU-nachname-1'] ?? ''),
            'fatherEmail' => sanitize_email($data['srfm-input-b09ab094-lbl-RW1haWw-telefon-1'] ?? ''),
            'fatherProfession' => sanitize_text_field($data['srfm-input-5409f30e-lbl-QmVydWYvTGVocmU-beruf-lehre'] ?? ''),
            'fatherContact' => sanitize_text_field($data['srfm-input-5d0f6a93-lbl-VGVsZWZvbg-telefon'] ?? ''),
            'fatherEmployer' => sanitize_text_field($data['srfm-input-73c27b26-lbl-QXJiZWl0Z2ViZXIvU2NodWxl-email-1'] ?? ''),
            'motherFirstName' => sanitize_text_field($data['srfm-input-0a0228a5-lbl-Vm9ybmFtZQ-arbeitgeber-schule-1'] ?? ''),
            'motherLastName' => sanitize_text_field($data['srfm-input-ef983e5f-lbl-TmFjaG5hbWU-arbeitgeber-schule-2'] ?? ''),
            'motherEmail' => sanitize_email($data['srfm-input-c944b3db-lbl-RW1haWw-email-2'] ?? ''),
            'motherProfession' => sanitize_text_field($data['srfm-input-49a33971-lbl-QmVydWYvTGVocmU-beruf-lehre-1'] ?? ''),
            'motherEmployer' => sanitize_text_field($data['srfm-input-5f695c1c-lbl-QXJiZWl0Z2ViZXIvU2NodWxl-arbeitgeber-schule-3'] ?? ''),
            'motherContact' => sanitize_text_field($data['srfm-input-adf751b1-lbl-VGVsZWZvbg-telefon-2'] ?? ''),
            'trainerApproval' => sanitize_text_field($data[''] ?? ''),
            'areasOfApplication' => sanitize_text_field($data['srfm-input-cb8f0899-lbl-RWluc2F0emJlcmVpY2hl-text-field-11'] ?? ''),
            'skillsAndResources' => sanitize_text_field($data['srfm-input-multi-choice-01aa6cb3-lbl-RsOkaGlna2VpdGVuIHVuZCBSZXNzb3VyY2Vu-multi-choice-3'] ?? ''),
            'possibleAreasOffices' => sanitize_text_field($data['srfm-input-20e077e8-lbl-TcO2Z2xpY2hlIEJlcmVpY2hlL8OEbXRlcg-text-field-12'] ?? ''),
            'volunteerInterest' => sanitize_text_field($data['srfm-input-multi-choice-71c31133-lbl-SW50ZXJlc3NlIGFuIEhlbGZlcmVpbnPDpHR6ZW4-multi-choice-2'] ?? ''),
            'officialPositionInterest' => sanitize_text_field($data['srfm-input-multi-choice-25aefce4-lbl-SW50ZXJlc3NlIGFuIGVpbmVtIEZ1bmt0aW9uw6Ryc2FtdA-interesse-an-einem-funktionarsamt'] ?? ''),
            'acceptStatutes' => sanitize_text_field($data['srfm-checkbox-be20abdd-lbl-SWNoIGhhYmUgYWt6ZXB0aWVyZSBkaWUgU3RhdHV0ZW4sIGRpZSBpY2ggZ2VsZXNlbiBoYWJlLg-checkbox-1'] ?? ''),
            'legalAgeGuardian' => sanitize_text_field($data['srfm-checkbox-b058afe7-lbl-SWNoIGJpbiB2b2xsasOkaHJpZyBvZGVyIGJpbiBkZXIgRXJ6aWVodW5nc2JlcmVjaHRpZ3RlIHZvbiBkZW0gYW56dW1lbGRlbmRlbiBNaW5kZXJqw6RocmlnZW4gVmVyZWluc21pdGdsaWVkLg-ich-bin-volljahrig-oder-bin-der-erziehungsberechtigte-von-dem-anzumeldenden-minderjahrigen-vereinsmitglied'] ?? ''),
            'imageVideoConsent' => sanitize_text_field($data['srfm-checkbox-eef2352c-lbl-QmlsZC0gdW5kIFZpZGVvbWF0ZXJpYWw-bild-und-videomaterial'] ?? ''),
            'volunteerConceptAccept' => sanitize_text_field($data['srfm-checkbox-b1453f7c-lbl-SWNoIGhhYmUgZGFzIEZyZWl3aWxsaWdlbi0gdW5kIEhlbGZlcmtvbnplcHQgZ2VsZXNlbiB1bmQgYWt6ZXB0aWVyZSBkaWVzZXMgS29uemVwdC4-ich-habe-das-freiwilligen-und-helferkonzept-gelesen-und-akzeptiere-dieses-konzept'] ?? ''),
            'membershipFees' => sanitize_text_field($data['srfm-checkbox-72d736d3-lbl-RGVyIE1pdGdsaWVkZXJiZWl0cmFnIGlzdCBmw7xyIGplZGVzIFZlcmVpbnNqYWhyIGdlc2NodWxkZXQ6-ich-bin-volljahrig-oder-bin-der-erziehungsberechtigte-von-dem-anzumeldenden-minderjahrigen-vereinsmitglied-1'] ?? ''),
            'completeInfo' => sanitize_text_field($data['srfm-checkbox-c4a78750-lbl-SWNoIGhhYmUgZGVuIFZlcmhhbHRlbnNrb2RleCBnZWxlc2VuIHVuZCBiaW4gZWludmVyc3RhbmRlbg-ich-habe-den-verhaltenskodex-gelesen-und-bin-einverstanden'] ?? ''),
            'memberType' => 'active',
            'memberStatus' => 'applicants',
            'status' => 'applicants',
            'customFields' => array(),
            'useSameAddressForBilling' => true,
            'is_wordpress' => true,
        );

        error_log('📦 Payload for Clufo: ' . print_r($payload, true));

        $token = get_option('clufo_token', '');
        if (empty($token)) {
            error_log('❌ Clufo Member Webhook: Missing clufo_token option');
            return $result;
        }

        $api_url = get_option('clufo_api_url', '');
        if (empty($api_url)) {
            error_log('❌ Clufo Member Webhook: Missing clufo_api_url option');
            return $result;
        }

        $endpoint = rtrim($api_url, '/') . '/api/club/member';
        $headers = array(
            'Authorization' => 'Bearer ' . $token,
        );

        $file = $this->get_uploaded_file($request);
        if ($file) {
            $body = $this->build_multipart_body($payload, $file);
        } else {
            $headers['Content-Type'] = 'application/json';
            $body = wp_json_encode($payload);
        }

        $response = wp_remote_post($endpoint, array(
            'headers' => $headers,
            'body' => $body,
            'timeout' => 30,
        ));

        if (is_wp_error($response)) {
            error_log('❌ Clufo Member API Error: ' . $response->get_error_message());
            return $result;
        }

        error_log('✅ Clufo API Response: ' . wp_remote_retrieve_body($response));

        return $result;
    }

    private function get_uploaded_file($request) {
        $file_params = $request->get_file_params();
        if (!empty($file_params[self::FILE_FIELD_KEY])) {
            $normalized = $this->normalize_file_array($file_params[self::FILE_FIELD_KEY]);
            if ($normalized) {
                return $normalized;
            }
        }

        if (!empty($_FILES[self::FILE_FIELD_KEY])) {
            $normalized = $this->normalize_file_array($_FILES[self::FILE_FIELD_KEY]);
            if ($normalized) {
                return $normalized;
            }
        }

        error_log('⚠️ Clufo Member Webhook: No upload file found for key ' . self::FILE_FIELD_KEY);
        return null;
    }

    private function normalize_file_array($file) {
        if (empty($file['name'])) {
            return null;
        }

        if (is_array($file['name'])) {
            $index = 0;
            if (empty($file['name'][$index])) {
                return null;
            }
            $file = array(
                'name' => $file['name'][$index] ?? '',
                'type' => $file['type'][$index] ?? '',
                'tmp_name' => $file['tmp_name'][$index] ?? '',
                'error' => $file['error'][$index] ?? UPLOAD_ERR_NO_FILE,
                'size' => $file['size'][$index] ?? 0,
            );
        }

        if (!isset($file['error']) || $file['error'] !== UPLOAD_ERR_OK) {
            error_log('⚠️ Clufo Member Webhook: Upload error ' . ($file['error'] ?? 'unknown'));
            return null;
        }

        if (empty($file['tmp_name']) || !file_exists($file['tmp_name'])) {
            error_log('⚠️ Clufo Member Webhook: Upload tmp file missing');
            return null;
        }

        return $file;
    }

    private function build_multipart_body($payload, $file) {
        $form_fields = array();
        foreach ($payload as $key => $value) {
            if (is_bool($value)) {
                $form_fields[$key] = $value ? '1' : '0';
            } elseif (is_array($value)) {
                $form_fields[$key] = wp_json_encode($value);
            } else {
                $form_fields[$key] = (string) $value;
            }
        }

        if (function_exists('curl_file_create')) {
            $form_fields[self::FILE_FORM_FIELD] = curl_file_create($file['tmp_name'], $file['type'], $file['name']);
        } else {
            $form_fields[self::FILE_FORM_FIELD] = '@' . $file['tmp_name'];
        }

        return $form_fields;
    }
}

new Clufo_Member_Webhook();

