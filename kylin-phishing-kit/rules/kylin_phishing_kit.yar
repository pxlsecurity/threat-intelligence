/*
   Kylin phishing kit — PXLSec, 2026-11-27. TLP:CLEAR.
   Written from pages and scripts served to an ordinary visitor. Intended for saved web content
   (proxy captures, crawler output, urlscan DOM dumps, browser cache), not for executables.
*/

rule Kylin_Admission_Gate_Page
{
    meta:
        description = "Kylin phishing kit: first-stage admission gate (blank page with browser integrity probe)"
        author = "PXLSec"
        date = "2026-11-27"
        reference_sha256_token_stripped = "031fe4541a7058081e369129146d5dc65c995b5def21a5b1e08c26dcb861c362"
    strings:
        $probe_id   = "id=\"browser-integrity-probe\"" ascii
        $state      = "__BROWSER_INTEGRITY_STATE__" ascii
        $bootstrap  = "/api/visitor/bootstrap" ascii
        $token      = "admissionToken" ascii
        $proof      = "accessProof" ascii
        $spinner    = "admission-spinner" ascii
        $cap_label  = "dmlzaXRvci1jYXAtdjE" ascii   // base64url("visitor-cap-v1")
    condition:
        filesize < 200KB and $bootstrap and 3 of ($probe_id, $state, $token, $proof, $spinner, $cap_label)
}

rule Kylin_AntiRed_Guard_Page
{
    meta:
        description = "Kylin phishing kit: second-stage 'anti-red guard' (counterfeit Cloudflare human check)"
        author = "PXLSec"
        date = "2026-11-27"
    strings:
        $g1 = "__KYLIN_ANTI_RED_GUARD__" ascii
        $g2 = "kylin-antired-guard" ascii
        $g3 = "data-kylin-antired-check" ascii
        $e1 = "/api/visitor/access/challenge" ascii
        $e2 = "/api/visitor/access/verify" ascii
        $ev = "kylin:antired-guard-pass" ascii
    condition:
        filesize < 600KB and 2 of ($g*) and 1 of ($e1, $e2, $ev)
}

rule Kylin_Theme_Page
{
    meta:
        description = "Kylin phishing kit: lure page with embedded theme, policy and client configuration"
        author = "PXLSec"
        date = "2026-11-27"
    strings:
        $p  = "window.__KYLIN_POLICY__" ascii
        $t  = "window.__KYLIN_THEME__" ascii
        $c  = "window.__KYLIN_CLIENT__" ascii
        $rt = "/runtime/kylin-client.js" ascii
        $bs = "kylin-theme-bootstrap.js" ascii
        $pl = "kylin-preloader" ascii
        $px = "/p.gif?d=" ascii
    condition:
        filesize < 2MB and 3 of them
}

rule Kylin_Client_Runtime
{
    meta:
        description = "Kylin phishing kit: kylin-client.js runtime (any build)"
        author = "PXLSec"
        date = "2026-11-27"
        reference_sha256 = "049bfab200920306b3eca571e21b017c0caba4a48b084e93b2b183addcc8da12"
    strings:
        $s1 = "kylin.realtime.contract.v1" ascii
        $s2 = "kylin.visitor.init.v2" ascii
        $s3 = "CURRENT_RESULT_TYPES" ascii
        $s4 = "customOtpValid" ascii
        $s5 = "reject_blacklist_card" ascii
        $s6 = "goframe-refactor" ascii
        $s7 = "kylin:verification-lifecycle" ascii
    condition:
        filesize < 5MB and 4 of them
}

rule Kylin_Operator_Verification_Page
{
    meta:
        description = "Kylin phishing kit: operator-built bank verification fragment (fake OTP / app-approval prompt)"
        author = "PXLSec"
        date = "2026-11-27"
    strings:
        $f  = "kylin-custom-verify-fragment" ascii
        $v  = "data-kylin-verification-type" ascii
        $s  = "data-kylin-submit-type" ascii
        $h  = "data-kylin-contract-hash" ascii
        $e  = "data-kylin-custom-error" ascii
    condition:
        filesize < 2MB and $f and 2 of ($v, $s, $h, $e)
}
