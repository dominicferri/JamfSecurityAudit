"""Known-bad / known-good controls for jamf_host_audit.js, driven through osascript with --fixture replay."""
import json
import os
import plistlib
import pty
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / 'jamf_host_audit.js'
LAUNCHER = HERE / 'run-jamfsecurityaudit.command'
SOFA_URL = 'https://sofafeed.macadmins.io/v1/macos_data_feed.json'
CURL = (f"/usr/bin/curl -fsSL --proto '=https' --proto-redir '=https' --max-redirs 0 --max-time 20 "
        f"--max-filesize 20971520 '{SOFA_URL}'")
PROFILES = '/usr/bin/profiles show -type configuration -output stdout-xml'
FDESETUP = '/usr/bin/fdesetup status'
SPCTL = '/usr/sbin/spctl --status'
AIRPORT = '/usr/sbin/system_profiler SPAirPortDataType -json'
SCREEN_LOCK = "/usr/bin/sudo -n -u 'student' /usr/sbin/sysadminctl -screenLock status"
LOGINWINDOW = '/usr/bin/defaults read /Library/Preferences/com.apple.loginwindow'
TCC = 'com.apple.TCC.configuration-profile-policy'
ENV = dict(os.environ, JAMF_HOST_AUDIT_FIXTURE='1')
FAKE_WIFI_PASSWORD = 'WifiSecret99'
SOFA = {'OSVersions': [
    {'OSVersion': 'Golden Gate 27', 'SecurityReleases': [
        {'ProductVersion': '27.0.1', 'ReleaseDate': '2026-09-28T00:00:00Z', 'ActivelyExploitedCVEs': ['CVE-2026-0001']},
        {'ProductVersion': '27.0', 'ReleaseDate': '2026-09-14T00:00:00Z', 'ActivelyExploitedCVEs': []},
        {'ProductVersion': '27.9', 'ReleaseDate': '2099-01-01T00:00:00Z', 'ActivelyExploitedCVEs': ['CVE-2099-9']}]},
    {'OSVersion': 'Tahoe 26', 'SecurityReleases': [
        {'ProductVersion': '26.7', 'ReleaseDate': '2026-09-14T00:00:00Z', 'ActivelyExploitedCVEs': []}]},
    {'OSVersion': 'Sequoia 15', 'SecurityReleases': [
        {'ProductVersion': '15.7.2', 'ReleaseDate': '2026-09-14T00:00:00Z', 'ActivelyExploitedCVEs': []}]},
    {'OSVersion': 'Sonoma 14', 'SecurityReleases': [
        {'ProductVersion': '14.8', 'ReleaseDate': '2025-09-14T00:00:00Z', 'ActivelyExploitedCVEs': []}]},
]}


def ok(out='', rc=0):
    return {'out': out, 'rc': rc}


def profile(name, *payloads):
    return {'ProfileDisplayName': name, 'ProfileIdentifier': f'com.test.{name}',
            'ProfileItems': [{'PayloadType': t, 'PayloadContent': c} for t, c in payloads]}


def profiles_xml(computer):
    return plistlib.dumps({'_computerlevel': computer}).decode()


BAD_PROFILES = [
    profile('LoginA', ('com.apple.loginwindow', {'SHOWFULLNAME': True, 'EnableGuestAccount': True})),
    profile('LoginB', ('com.apple.loginwindow', {'SHOWFULLNAME': False})),
    profile('PSSO', ('com.apple.extensiblesso', {'PlatformSSO': {'UserAuthorizationMode': 'Admin'}})),
    profile('WiFi', ('com.apple.wifi.managed', {'SSID_STR': 'Example', 'EncryptionType': 'None',
                                                'DisableAssociationMACRandomization': True}),
            ('com.apple.wifi.managed', {'SSID_STR': 'Secure', 'EncryptionType': 'WPA2', 'Password': FAKE_WIFI_PASSWORD,
                                        'EAPClientConfiguration': {'AcceptEAPTypes': [25]}})),
    profile('PPPC', ('com.apple.TCC.configuration-profile-policy', {'Services': {
        'SystemPolicyAllFiles': [{'Identifier': 'com.apple.Terminal', 'Allowed': True}],
        'Accessibility': [{'Identifier': 'com.teamviewer.TeamViewer', 'Authorization': 'Allow'}]}})),
    profile('Saver', ('com.apple.screensaver', {'idleTime': 900})),
]
GOOD_PROFILES = [
    profile('FileVault', ('com.apple.MCX.FileVault2', {'Enable': 'On'}),
            ('com.apple.security.FDERecoveryKeyEscrow', {'Location': 'Jamf'})),
    profile('Login', ('com.apple.loginwindow', {'SHOWFULLNAME': True, 'DisableGuestAccount': True})),
    profile('PSSO', ('com.apple.extensiblesso', {'PlatformSSO': {'UserAuthorizationMode': 'Standard'}})),
    profile('WiFi', ('com.apple.wifi.managed', {'SSID_STR': 'Secure', 'EncryptionType': 'WPA2', 'EAPClientConfiguration': {
        'AcceptEAPTypes': [13], 'TLSTrustedServerNames': ['radius.test.invalid']}})),
    profile('PPPC', ('com.apple.TCC.configuration-profile-policy', {'Services': {
        'SystemPolicyAllFiles': [{'Identifier': 'com.vendor.backup', 'Allowed': True}]}})),
    profile('Saver', ('com.apple.screensaver', {'idleTime': 900, 'askForPassword': True, 'askForPasswordDelay': 0})),
]
PWPOLICY_DEFAULT = plistlib.dumps({'policyCategoryPasswordContent': [
    {'policyIdentifier': 'com.apple.defaultpasswordpolicy.fde'}]}).decode()
PWPOLICY_MANAGED = plistlib.dumps({'policyCategoryPasswordContent': [
    {'policyIdentifier': 'com.apple.defaultpasswordpolicy.fde'}, {'policyIdentifier': 'com.apple.policy.legacy.minChars'}]}).decode()


def absent_key(key):
    return ok(f"Error: Could not find key '{key}' in domain 'com.apple.loginwindow'.", 1)


def absent_key_before_macos_27(key):
    return ok(f'2026-01-01 00:00:00.000 defaults[1:2] \nThe domain/default pair of (/Library/Preferences/com.apple.loginwindow, {key}) '
              'does not exist', 1)


def no_folder(path):
    return ok(f'ls: {path}: No such file or directory', 1)


def bad():
    return {'commands': {
        '/usr/bin/id -u': ok('0'),
        '/usr/bin/stat -f%Su /dev/console': ok('student'),
        '/usr/sbin/scutil --get ComputerName': ok('lab-01'),
        '/usr/bin/fdesetup status': ok('FileVault is On.'),
        '/usr/bin/fdesetup haspersonalrecoverykey': ok('false'),
        '/bin/test -f /var/db/FileVaultPRK.dat': ok('', 1),
        '/usr/bin/profiles status -type enrollment': ok('Enrolled via DEP: No\nMDM enrollment: Yes\nMDM server: https://jamf.test.invalid:8443/mdm/ServerURL'),
        '/usr/bin/profiles status -type bootstraptoken': ok('profiles: Bootstrap Token supported on server: YES\nprofiles: Bootstrap Token escrowed to server: NO'),
        '/usr/sbin/system_profiler SPHardwareDataType -json': ok(json.dumps({'SPHardwareDataType': [
            {'activation_lock_status': 'activation_lock_enabled', 'machine_name': 'MacBook Air', 'chip_type': 'Apple M5'}]})),
        '/usr/sbin/system_profiler SPAirPortDataType -json': ok(json.dumps({'SPAirPortDataType': [{'spairport_airport_interfaces': [
            {'spairport_current_network_information': {'spairport_security_mode': 'spairport_security_mode_wpa2_enterprise'}}]}]})),
        '/usr/bin/sw_vers -productVersion': ok('27.0'),
        '/usr/bin/dscl . -list /Users': ok('_spotlight\nadmin\njamf\nroot\nstudent'),
        '/usr/bin/dscl . -list /Users UniqueID': ok('_spotlight 89\njamf 502\nroot 0\nstudent 501'),
        '/usr/bin/dscl . -read /Groups/admin GroupMembership': ok('GroupMembership: root admin student'),
        "/usr/bin/dsmemberutil checkmembership -U 'student' -G admin": ok('user is a member of the group'),
        "/usr/bin/dsmemberutil checkmembership -U 'jamf' -G admin": ok('user is not a member of the group'),
        "/usr/bin/dscl . -read '/Users/admin' IsHidden": ok('dsAttrTypeNative:IsHidden: 1'),   # as a dscl-created stub shows it
        PROFILES: ok(profiles_xml(BAD_PROFILES)),
        '/usr/bin/defaults read /Library/Preferences/com.apple.loginwindow GuestEnabled': ok('1'),
        '/usr/bin/defaults read /Library/Preferences/com.apple.loginwindow autoLoginUser': ok('student'),
        '/usr/sbin/dsconfigad -show': ok('Active Directory Forest = ad.test.invalid\nActive Directory Domain = ad.test.invalid\n'
                                         'Allowed admin groups = TEST\\Domain Admins'),
        '/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate': ok('Firewall is disabled. (State = 0)'),
        '/bin/launchctl print system/com.openssh.sshd >/dev/null': ok(),
        '/bin/launchctl print system/com.apple.screensharing >/dev/null': ok(),
        "/bin/ls -1 '/Applications'": ok('Safari.app\nTeamViewer.app\nAnyDesk.app'),
        "/bin/ls -1 '/Applications/Utilities'": ok('Terminal.app'),
        "/bin/ls -1 '/Users/student/Applications'": no_folder('/Users/student/Applications'),
        "/bin/ls -1 '/Library/LaunchDaemons'": ok('com.vendor.helper.plist'),
        "/bin/ls -1 '/Library/LaunchAgents'": ok(''),
        "/bin/ls -1 '/opt'": ok('homebrew'),
        '/usr/bin/csrutil status': ok('System Integrity Protection status: disabled.'),
        SPCTL: ok('assessments disabled', 1),
        "/usr/bin/sudo -n -u 'student' /usr/sbin/sysadminctl -screenLock status": ok('2026-10-07 sysadminctl[1:2] screenLock is off'),
        '/usr/bin/pwpolicy getaccountpolicies': ok('Getting global account policies\n' + PWPOLICY_DEFAULT),
        CURL: ok(json.dumps(SOFA)),
    }, 'files': {'/Library/Application Support/Apple/Remote Desktop/RemoteManagement.launchd': 'enabled',
                 '/Library/LaunchDaemons/com.vendor.helper.plist': plistlib.dumps({'Label': 'com.teamviewer.helper'}).decode()}}


def good():
    f = bad()
    c = f['commands']
    c.update({
        '/usr/bin/fdesetup haspersonalrecoverykey': ok('true'),
        '/bin/test -f /var/db/FileVaultPRK.dat': ok(),
        '/usr/bin/profiles status -type enrollment': ok('Enrolled via DEP: Yes\nMDM enrollment: Yes (User Approved)\nMDM server: https://jamf.test.invalid:8443/mdm/ServerURL'),
        '/usr/bin/profiles status -type bootstraptoken': ok('profiles: Bootstrap Token supported on server: YES\nprofiles: Bootstrap Token escrowed to server: YES'),
        '/usr/sbin/system_profiler SPHardwareDataType -json': ok(json.dumps({'SPHardwareDataType': [
            {'activation_lock_status': 'activation_lock_disabled', 'machine_name': 'MacBook Air', 'chip_type': 'Apple M5'}]})),
        '/usr/bin/sw_vers -productVersion': ok('27.0.1'),
        '/usr/bin/dscl . -list /Users': ok('_spotlight\nadmin\njamf\nroot\nstudent'),
        '/usr/bin/dscl . -list /Users UniqueID': ok('_spotlight 89\nadmin 503\njamf 502\nroot 0\nstudent 501'),
        '/usr/bin/dscl . -read /Groups/admin GroupMembership': ok('GroupMembership: root jamf admin'),
        "/usr/bin/dsmemberutil checkmembership -U 'student' -G admin": ok('user is not a member of the group'),
        "/usr/bin/dsmemberutil checkmembership -U 'jamf' -G admin": ok('user is a member of the group'),
        "/usr/bin/dsmemberutil checkmembership -U 'admin' -G admin": ok('user is a member of the group'),
        PROFILES: ok(profiles_xml(GOOD_PROFILES)),
        '/usr/bin/defaults read /Library/Preferences/com.apple.loginwindow GuestEnabled': ok('0'),
        f'{LOGINWINDOW} autoLoginUser': absent_key('autoLoginUser'),
        '/usr/sbin/dsconfigad -show': ok(''),
        '/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate': ok('Firewall is enabled. (State = 1)'),
        '/bin/launchctl print system/com.openssh.sshd >/dev/null': ok('', 113),
        '/bin/launchctl print system/com.apple.screensharing >/dev/null': ok('', 113),
        "/bin/ls -1 '/Applications'": ok('Safari.app'),
        '/usr/bin/csrutil status': ok('System Integrity Protection status: enabled.'),
        '/usr/sbin/spctl --status': ok('assessments enabled'),
        '/usr/bin/pwpolicy getaccountpolicies': ok('Getting global account policies\n' + PWPOLICY_MANAGED),
    })
    f['files'] = {}
    return f


class HostAuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def run_audit(self, fixture, *extra, env=ENV):
        fx = self.dir / 'fixture.json'
        fx.write_text(json.dumps(fixture))
        html, js = self.dir / 'r.html', self.dir / 'r.json'
        return subprocess.run(['/usr/bin/osascript', '-l', 'JavaScript', str(SCRIPT), '--fixture', str(fx), '--html', str(html),
                               '--json', str(js), *extra], capture_output=True, text=True, timeout=60, env=env)

    def audit(self, fixture, *extra):
        p = self.run_audit(fixture, *extra)
        self.assertEqual(p.returncode, 0, p.stderr)
        html, js = self.dir / 'r.html', self.dir / 'r.json'
        data = json.loads(js.read_text())
        return {r['id']: r for r in data['results']}, data, html.read_text(), p.stdout + p.stderr

    def test_known_bad_fires(self):
        r, data, _, _ = self.audit(bad())
        expected = {'FV-03': 1, 'FV-04': 1, 'MDM-02': 1, 'MDM-03': 1, 'ACC-01': 1, 'ACC-02': 1, 'ACC-03': 1,
                    'ACC-06': 2, 'ACC-07': 1, 'ACC-08': 1, 'DIR-01': 1, 'DIR-02': 1, 'NET-01': 1, 'NET-02': 1, 'NET-03': 2,
                    'NET-04': 2, 'NET-05': 1, 'NET-06': 1, 'NET-07': 1, 'OS-01': 1, 'OS-02': 1, 'SEC-01': 2, 'SEC-02': 1,
                    'SEC-04': 1, 'SEC-05': 1, 'PRF-01': 1, 'PRF-04': 1, 'PRF-06': 1}
        for rid, n in expected.items():
            self.assertEqual((r[rid]['status'], len(r[rid]['items'])), ('FAIL', n), (rid, r[rid]))
        self.assertEqual(r['FV-01']['status'], 'PASS')
        self.assertEqual(r['OS-03']['status'], 'PASS')
        self.assertEqual(r['NET-05']['severity'], 'Medium')     # AutoJoin defaults on
        self.assertEqual(r['PRF-04']['severity'], 'High')
        self.assertIn('IsHidden=1', r['ACC-02']['items'][0]['detail'])
        teamviewer = next(i['detail'] for i in r['NET-04']['items'] if i['name'] == 'TeamViewer')
        self.assertIn('/Library/LaunchDaemons/com.vendor.helper.plist', teamviewer)   # matched by its Label
        self.assertIn('CVE-2026-0001', r['OS-01']['items'][0]['detail'])
        self.assertNotIn('CVE-2099-9', r['OS-01']['items'][0]['detail'])   # releases after today are ignored
        self.assertEqual(data['incomplete'], [])

    def test_known_good_passes(self):
        r, data, _, _ = self.audit(good())
        bad_status = {k: (v['status'], v['items'], v['note']) for k, v in r.items()
                      if v['status'] not in ('PASS',) and k not in ('DIR-02',)}
        self.assertEqual(bad_status, {})
        self.assertEqual(r['DIR-02']['status'], 'SKIP')         # not bound
        self.assertIn('com.apple.policy.legacy.minChars', r['SEC-05']['note'])
        self.assertEqual(data['incomplete'], [])

    def test_filevault_off_and_old_macos(self):
        f = bad()
        f['commands']['/usr/bin/fdesetup status'] = ok('FileVault is Off.')
        f['commands']['/usr/bin/sw_vers -productVersion'] = ok('14.8')
        r, _, _, _ = self.audit(f)
        self.assertEqual(r['FV-01']['status'], 'FAIL')
        self.assertIn('No installed profile enforces FileVault', r['FV-01']['note'])
        self.assertEqual(r['FV-03']['status'], 'SKIP')
        self.assertIn('FileVault off', r['ACC-07']['items'][0]['detail'])
        self.assertEqual(r['OS-03']['status'], 'FAIL')
        self.assertEqual(r['OS-02']['status'], 'SKIP')

    def test_without_admin_password_root_checks_skip_and_audit_is_incomplete(self):
        f = bad()
        f['commands']['/usr/bin/id -u'] = ok('501')
        r, data, html, out = self.audit(f)
        for rid in ('FV-03', 'FV-04', 'MDM-03', 'ACC-08', 'NET-05', 'NET-06', 'PRF-01', 'PRF-04', 'PRF-06', 'SEC-04'):
            self.assertEqual(r[rid]['status'], 'SKIP', rid)
        self.assertEqual(r['NET-01']['status'], 'FAIL')
        self.assertTrue(data['incomplete'])
        self.assertIn('Incomplete audit', html)
        self.assertIn('INCOMPLETE AUDIT', out)

    def test_no_sofa_feed_skips_os_checks(self):
        r, data, _, _ = self.audit(bad(), '--offline')
        for rid in ('OS-01', 'OS-02', 'OS-03'):
            self.assertEqual(r[rid]['status'], 'SKIP', rid)
            self.assertTrue(r[rid]['incomplete'], rid)
        self.assertIn('OS-01', ' '.join(data['incomplete']))

    def test_unknown_commands_only_skip_and_mark_audit_incomplete(self):
        r, data, _, _ = self.audit({"commands": {"/usr/bin/id -u": ok("0")}})
        self.assertFalse([k for k, v in r.items() if v['status'] == 'ERROR'], 'a check crashed on empty input')
        self.assertEqual({k: v['status'] for k, v in r.items() if v['status'] in ('PASS', 'FAIL')}, {})
        self.assertTrue(data['incomplete'])

    def test_failed_collectors_skip_and_mark_audit_incomplete(self):
        f = good()
        for command in ('/usr/bin/fdesetup status', '/usr/bin/profiles status -type bootstraptoken',
                        '/usr/bin/defaults read /Library/Preferences/com.apple.loginwindow autoLoginUser',
                        '/usr/sbin/dsconfigad -show', '/usr/bin/csrutil status'):
            f['commands'][command] = ok('command failed', 70)
        r, data, _, _ = self.audit(f)
        for rid in ('FV-01', 'MDM-03', 'ACC-07', 'DIR-01', 'DIR-02', 'SEC-01'):
            self.assertEqual(r[rid]['status'], 'SKIP', rid)
            self.assertTrue(r[rid]['incomplete'], rid)
        summary = ' '.join(data['incomplete'])
        for rid in ('FV-01', 'MDM-03', 'ACC-07', 'DIR-01', 'SEC-01'):
            self.assertIn(rid, summary)

    def test_partial_security_evidence_keeps_finding_and_marks_incomplete(self):
        f = bad()
        f['commands']['/usr/sbin/spctl --status'] = ok('command failed', 70)
        r, data, _, _ = self.audit(f)
        self.assertEqual(r['SEC-01']['status'], 'FAIL')
        self.assertEqual([i['name'] for i in r['SEC-01']['items']], ['System Integrity Protection'])
        self.assertTrue(r['SEC-01']['incomplete'])
        self.assertIn('SEC-01', ' '.join(data['incomplete']))

    def test_report_is_private_and_keeps_secrets_out(self):
        _, _, html, _ = self.audit(bad())
        self.assertNotIn(FAKE_WIFI_PASSWORD, html)
        self.assertEqual(os.stat(self.dir / 'r.html').st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(self.dir / 'r.json').st_mode & 0o777, 0o600)
        self.assertIn("default-src 'none'", html)
        self.assertNotIn('<script', html)

    def test_failed_membership_lookup_skips_instead_of_passing(self):
        f = good()
        f['commands']["/usr/bin/dsmemberutil checkmembership -U 'student' -G admin"] = ok('There was an unknown error.', 7)
        f['commands']["/usr/bin/dsmemberutil checkmembership -U 'jamf' -G admin"] = ok('', 7)
        f['commands']["/usr/bin/dsmemberutil checkmembership -U 'admin' -G admin"] = ok('', 7)
        r, _, _, _ = self.audit(f)
        self.assertEqual(r['ACC-01']['status'], 'SKIP')
        self.assertEqual(r['ACC-03']['status'], 'SKIP')

    def test_failed_dscl_skips_account_checks(self):
        f = good()
        f['commands']['/usr/bin/dscl . -list /Users'] = ok('', 1)
        f['commands']['/usr/bin/dscl . -read /Groups/admin GroupMembership'] = ok('', 1)
        r, _, _, _ = self.audit(f)
        self.assertEqual(r['ACC-02']['status'], 'SKIP')
        self.assertEqual(r['ACC-03']['status'], 'SKIP')
        self.assertEqual(r['ACC-01']['status'], 'PASS')        # decided by dsmemberutil, not by dscl

    def test_unlistable_folders_skip_remote_control_check(self):
        f = bad()
        for d in ('/Applications', '/Applications/Utilities', '/Library/LaunchDaemons', '/Library/LaunchAgents', '/opt'):
            f['commands'][f"/bin/ls -1 '{d}'"] = ok('ls: Operation not permitted', 1)
        r, _, _, _ = self.audit(f)
        self.assertEqual(r['NET-04']['status'], 'SKIP')

    def test_failed_profiles_listing_skips_profile_checks(self):
        f = good()
        f['commands'][PROFILES] = ok('profiles: error', 1)
        r, data, _, _ = self.audit(f)
        for rid in ('ACC-06', 'FV-04', 'SEC-04', 'PRF-01'):
            self.assertEqual(r[rid]['status'], 'SKIP', rid)
            self.assertTrue(r[rid]['incomplete'], rid)
        self.assertIn('PRF-01', ' '.join(data['incomplete']))
        self.assertEqual(r['FV-01']['status'], 'PASS')          # FileVault on: fdesetup decides
        f['commands']['/usr/bin/fdesetup status'] = ok('FileVault is Off.')
        r, _, _, _ = self.audit(f)
        self.assertEqual(r['FV-01']['status'], 'FAIL')
        self.assertIn('is unknown', r['FV-01']['note'])
        self.assertNotIn('No installed profile', r['FV-01']['note'])

    def test_unparseable_profiles_output_skips(self):
        f = good()
        f['commands'][PROFILES] = ok('<?xml version="1.0"?><plist><dict><key>broken')
        r, _, _, _ = self.audit(f)
        self.assertEqual(r['SEC-04']['status'], 'SKIP')

    def test_empty_certificate_anchor_list_is_not_a_pin(self):
        f = good()
        anchored = [profile('WiFi', ('com.apple.wifi.managed', {'SSID_STR': 'Secure', 'EncryptionType': 'WPA2',
                    'EAPClientConfiguration': {'AcceptEAPTypes': [25], 'PayloadCertificateAnchorUUID': []}}))]
        f['commands'][PROFILES] = ok(profiles_xml(GOOD_PROFILES[:3] + anchored + GOOD_PROFILES[4:]))
        r, _, _, _ = self.audit(f)
        self.assertEqual(r['NET-07']['status'], 'FAIL')

    def test_macos_newer_than_sofa_skips(self):
        f = good()
        f['commands']['/usr/bin/sw_vers -productVersion'] = ok('28.0')
        r, _, _, _ = self.audit(f)
        for rid in ('OS-01', 'OS-02', 'OS-03'):
            self.assertEqual(r[rid]['status'], 'SKIP', rid)
            self.assertIn('does not list macOS 28.0', r[rid]['note'])

    def test_background_security_improvement_suffix_counts(self):
        f = good()
        f['commands']['/usr/bin/sw_vers -productVersionExtra'] = ok('(a)')
        r, _, _, _ = self.audit(f)
        self.assertEqual(r['OS-02']['status'], 'PASS')
        self.assertIn('Background Security Improvement', r['OS-02']['note'])
        f['commands'][CURL] = ok(json.dumps({'OSVersions': [dict(SOFA['OSVersions'][0], SecurityReleases=[
            {'ProductVersion': '27.0.1 (b)', 'ReleaseDate': '2026-10-01T00:00:00Z', 'ActivelyExploitedCVEs': ['CVE-2026-0002']}]
            + SOFA['OSVersions'][0]['SecurityReleases'])] + SOFA['OSVersions'][1:]}))
        r, _, _, _ = self.audit(f)
        self.assertEqual(r['OS-02']['status'], 'FAIL')
        self.assertIn('CVE-2026-0002', r['OS-01']['items'][0]['detail'])

    def test_long_screen_saver_grace_period_is_not_enforcement(self):
        f = good()
        saver = [profile('Saver', ('com.apple.screensaver', {'askForPassword': True, 'askForPasswordDelay': 2147483647}))]
        f['commands'][PROFILES] = ok(profiles_xml(GOOD_PROFILES[:5] + saver))
        r, _, _, _ = self.audit(f)
        self.assertEqual(r['SEC-04']['status'], 'FAIL')
        self.assertIn('over 300 seconds', r['SEC-04']['items'][0]['detail'])

    def test_missing_screen_saver_grace_period_is_not_enforcement(self):
        f = good()
        saver = [profile('Saver', ('com.apple.screensaver', {'askForPassword': True}))]
        f['commands'][PROFILES] = ok(profiles_xml(GOOD_PROFILES[:5] + saver))
        r, _, _, _ = self.audit(f)
        self.assertEqual(r['SEC-04']['status'], 'FAIL')
        self.assertIn('missing or invalid', r['SEC-04']['items'][0]['detail'])

    def test_unexpected_profile_string_is_not_copied_to_reports(self):
        sentinel = 'UNEXPECTED_PRIVATE_VALUE_FOR_TEST'
        f = good()
        profiles = GOOD_PROFILES.copy()
        profiles[1] = profile('Login', ('com.apple.loginwindow', {
            'SHOWFULLNAME': True, 'DisableGuestAccount': True, 'SupportNote': 'first'}))
        profiles.append(profile('Login2', ('com.apple.loginwindow', {'SupportNote': sentinel})))
        f['commands'][PROFILES] = ok(profiles_xml(profiles))
        r, data, html, _ = self.audit(f)
        self.assertEqual(r['PRF-01']['status'], 'FAIL')
        self.assertNotIn(sentinel, html)
        self.assertNotIn(sentinel, json.dumps(data))

    def test_fixture_refused_without_env_var(self):
        env = {k: v for k, v in os.environ.items() if k != 'JAMF_HOST_AUDIT_FIXTURE'}
        p = self.run_audit(bad(), env=env)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn('--fixture is for the test suite only', p.stderr)
        self.assertFalse((self.dir / 'r.html').exists())

    def test_symlinked_report_destination_is_refused(self):
        target = self.dir / 'elsewhere.txt'
        target.write_text('keep')
        (self.dir / 'r.html').symlink_to(target)
        p = self.run_audit(bad())
        self.assertNotEqual(p.returncode, 0)
        self.assertIn('refusing to write through a symlink', p.stderr)
        self.assertEqual(target.read_text(), 'keep')
        self.assertTrue((self.dir / 'r.html').is_symlink())

    def with_profiles(self, *installed):
        f = good()
        f['commands'][PROFILES] = ok(profiles_xml(list(installed)))
        return f

    def test_absent_preference_key_is_understood_on_every_macos(self):
        for absent in (absent_key, absent_key_before_macos_27):
            f = good()
            for key in ('GuestEnabled', 'autoLoginUser'):
                f['commands'][f'{LOGINWINDOW} {key}'] = absent(key)
            r, data, _, _ = self.audit(f)
            self.assertEqual((r['ACC-06']['status'], r['ACC-07']['status']), ('PASS', 'PASS'), absent.__name__)
            self.assertEqual(data['incomplete'], [])

    def test_unreadable_preference_domain_is_missing_evidence(self):
        f = good()
        f['commands'][f'{LOGINWINDOW} autoLoginUser'] = ok("Error: Domain 'com.apple.loginwindow' not found.", 1)
        r, _, _, _ = self.audit(f)
        self.assertEqual((r['ACC-07']['status'], r['ACC-07']['incomplete']), ('SKIP', True))

    def test_gatekeeper_off_is_a_finding(self):
        f = good()
        f['commands'][SPCTL] = ok('assessments disabled', 1)
        r, data, _, _ = self.audit(f)
        self.assertEqual(r['SEC-01']['status'], 'FAIL')
        self.assertEqual([i['name'] for i in r['SEC-01']['items']], ['Gatekeeper'])
        self.assertEqual(data['incomplete'], [])

    def test_automatic_login_is_reported_when_filevault_state_is_unknown(self):
        f = good()
        f['commands'][f'{LOGINWINDOW} autoLoginUser'] = ok('student')
        f['commands'][FDESETUP] = ok('error', 70)
        r, _, _, _ = self.audit(f)
        self.assertEqual(r['ACC-07']['status'], 'FAIL')
        self.assertIn('FileVault unknown', r['ACC-07']['items'][0]['detail'])

    def test_guest_enabled_by_profile_is_reported_when_the_preference_is_unreadable(self):
        f = self.with_profiles(profile('Guest', ('com.apple.MCX', {'EnableGuestAccount': True})))
        f['commands'][f'{LOGINWINDOW} GuestEnabled'] = ok('error', 70)
        r, _, _, _ = self.audit(f)
        self.assertEqual((r['ACC-06']['status'], r['ACC-06']['incomplete']), ('FAIL', True))

    def test_guest_keys_set_to_false_do_not_enable_guest(self):
        r, _, _, _ = self.audit(self.with_profiles(
            profile('Guest', ('com.apple.MCX', {'EnableGuestAccount': False, 'DisableGuestAccount': False}))))
        self.assertEqual(r['ACC-06']['status'], 'PASS')

    def test_disabled_filevault_payload_is_not_called_enforcement(self):
        f = self.with_profiles(profile('FV', ('com.apple.MCX.FileVault2', {'Enable': 'Off'})))
        f['commands'][FDESETUP] = ok('FileVault is Off.')
        r, _, _, _ = self.audit(f)
        self.assertIn('No installed profile enforces FileVault', r['FV-01']['note'])

    def test_recovery_key_answer_during_encryption_is_not_a_finding(self):
        f = good()
        f['commands'][FDESETUP] = ok('FileVault is On.\nEncryption in progress: Percent completed = 3')
        f['commands']['/usr/bin/fdesetup haspersonalrecoverykey'] = ok('false')
        r, _, _, _ = self.audit(f)
        self.assertEqual((r['FV-03']['status'], r['FV-03']['incomplete']), ('SKIP', True))
        self.assertIn('Encryption in progress', r['FV-01']['note'])
        f['commands']['/usr/bin/fdesetup haspersonalrecoverykey'] = ok('true')
        r, _, _, _ = self.audit(f)
        self.assertEqual(r['FV-03']['status'], 'PASS')

    def test_hidden_admin_with_a_low_uid_is_a_working_admin(self):
        f = good()
        f['commands']['/usr/bin/dscl . -list /Users'] = ok('daemon\njamf\nnobody\nroot\nstudent')
        f['commands']['/usr/bin/dscl . -list /Users UniqueID'] = ok('daemon 1\njamf 80\nnobody -2\nroot 0\nstudent 501')
        r, _, _, _ = self.audit(f)
        self.assertEqual(r['ACC-03']['status'], 'PASS')
        self.assertIn('jamf', r['ACC-03']['note'])
        f['commands']["/usr/bin/dsmemberutil checkmembership -U 'jamf' -G admin"] = ok('user is not a member of the group')
        r, _, _, _ = self.audit(f)
        self.assertEqual(r['ACC-03']['status'], 'FAIL')

    def test_platform_sso_groups_mode_with_a_broad_admin_group(self):
        def sso(mode, *groups):
            return self.with_profiles(profile('PSSO', ('com.apple.extensiblesso', {'PlatformSSO': {
                'UserAuthorizationMode': mode, 'AdministratorGroups': list(groups)}})))
        r, _, _, _ = self.audit(sso('Groups', 'Mac Admins', 'EXAMPLE\\Domain Users'))
        self.assertEqual(r['ACC-08']['status'], 'FAIL')
        self.assertIn('Domain Users', r['ACC-08']['items'][0]['detail'])
        r, _, _, _ = self.audit(sso('Groups', 'Mac Admins'))
        self.assertEqual(r['ACC-08']['status'], 'PASS')
        self.assertIn('Mac Admins', r['ACC-08']['note'])
        r, _, _, _ = self.audit(sso('Standard', 'Domain Users'))
        self.assertEqual(r['ACC-08']['status'], 'PASS')

    def test_remote_control_tools_are_found_by_app_and_by_launch_item(self):
        f = good()
        f['commands']["/bin/ls -1 '/Applications'"] = ok('BeyondTrust Remote Support Jump Client.app\nBeyondTrust Privilege Management.app\nSafari.app')
        f['commands']["/bin/ls -1 '/Library/LaunchAgents'"] = ok('org.chromium.chromoting.plist\nconnectwisecontrol-abc123.plist\ncom.vendor.plist')
        r, _, _, _ = self.audit(f)
        self.assertEqual({i['name']: i['detail'] for i in r['NET-04']['items']}, {
            'BeyondTrust': '/Applications/BeyondTrust Remote Support Jump Client.app',
            'Chrome Remote Desktop': '/Library/LaunchAgents/org.chromium.chromoting.plist',
            'ScreenConnect': '/Library/LaunchAgents/connectwisecontrol-abc123.plist'})

    def test_one_unlistable_folder_marks_remote_control_check_incomplete(self):
        f = good()
        f['commands']["/bin/ls -1 '/Applications'"] = ok('ls: /Applications: Operation not permitted', 1)
        r, data, _, _ = self.audit(f)
        self.assertEqual((r['NET-04']['status'], r['NET-04']['incomplete']), ('SKIP', True))
        self.assertIn('NET-04', ' '.join(data['incomplete']))

    def test_failed_wifi_query_is_missing_evidence(self):
        for answer in (ok('', 142), ok('not json')):
            f = self.with_profiles()
            f['commands'][AIRPORT] = answer
            r, _, _, _ = self.audit(f)
            self.assertEqual((r['NET-07']['status'], r['NET-07']['incomplete']), ('SKIP', True))
            self.assertNotIn('not on an enterprise', r['NET-07']['note'])
        f['commands'][AIRPORT] = ok('{"SPAirPortDataType": []}')
        r, _, _, _ = self.audit(f)
        self.assertEqual((r['NET-07']['status'], r['NET-07']['incomplete']), ('SKIP', False))

    def test_unknown_macos_version_is_missing_evidence(self):
        for answer in (ok('', 1), ok('')):
            f = good()
            f['commands']['/usr/bin/sw_vers -productVersion'] = answer
            r, data, _, _ = self.audit(f)
            for rid in ('OS-01', 'OS-02', 'OS-03'):
                self.assertEqual((r[rid]['status'], r[rid]['incomplete']), ('SKIP', True), rid)
            self.assertIn(['macOS', 'unknown'], data['facts'])

    def test_empty_sofa_feed_is_missing_evidence(self):
        f = good()
        f['commands'][CURL] = ok('{"OSVersions": []}')
        r, _, _, _ = self.audit(f)
        for rid in ('OS-01', 'OS-02', 'OS-03'):
            self.assertEqual((r[rid]['status'], r[rid]['incomplete']), ('SKIP', True), rid)

    def test_older_macos_with_a_late_release(self):
        feed = json.loads(json.dumps(SOFA))
        feed['OSVersions'][3]['SecurityReleases'].insert(
            0, {'ProductVersion': '14.8.10', 'ReleaseDate': '2026-12-21T00:00:00Z', 'ActivelyExploitedCVEs': []})
        f = good()
        f['commands'][CURL] = ok(json.dumps(feed))
        f['commands']['/usr/bin/sw_vers -productVersion'] = ok('14.8.9')
        r, _, _, _ = self.audit(f)
        self.assertEqual(r['OS-02']['status'], 'FAIL')
        self.assertIn('older than 14.8.10', r['OS-02']['items'][0]['detail'])
        self.assertEqual(r['OS-03']['status'], 'FAIL')
        self.assertIn('14.8.10 (2026-12-21)', r['OS-03']['items'][0]['detail'])
        f['commands']['/usr/bin/sw_vers -productVersion'] = ok('14.8.10')
        r, _, _, _ = self.audit(f)
        self.assertEqual((r['OS-01']['status'], r['OS-02']['status'], r['OS-03']['status']), ('SKIP', 'SKIP', 'FAIL'))

    def test_screen_saver_keys_in_separate_profiles_count_together(self):
        def split(*delays):
            return self.with_profiles(profile('Ask', ('com.apple.screensaver', {'askForPassword': True})),
                                      *(profile(f'Delay{d}', ('com.apple.screensaver', {'askForPasswordDelay': d})) for d in delays))
        self.assertEqual(self.audit(split(0))[0]['SEC-04']['status'], 'PASS')
        self.assertEqual(self.audit(split(0, 2147483647))[0]['SEC-04']['status'], 'FAIL')

    def test_passcode_grace_period_counts_only_when_the_mac_confirms_it(self):
        f = self.with_profiles(profile('Passcode', ('com.apple.mobiledevice.passwordpolicy', {'maxGracePeriod': 5})))
        for answer, status in (('screenLock delay is 300 seconds', 'PASS'), ('screenLock delay is immediate', 'PASS'),
                               ('screenLock delay is 900 seconds', 'FAIL'), ('screenLock is off', 'FAIL')):
            f['commands'][SCREEN_LOCK] = ok(f'2026-10-07 10:00:00.000 sysadminctl[1:2] {answer}')
            r, _, _, _ = self.audit(f)
            self.assertEqual(r['SEC-04']['status'], status, answer)

    def test_unreadable_password_policy_is_missing_evidence(self):
        f = good()
        f['commands']['/usr/bin/pwpolicy getaccountpolicies'] = ok('Getting global account policies\ngarbage')
        r, _, _, _ = self.audit(f)
        self.assertEqual((r['SEC-05']['status'], r['SEC-05']['incomplete']), ('SKIP', True))
        f['commands']['/usr/bin/pwpolicy getaccountpolicies'] = ok('Getting global account policies')
        r, _, _, _ = self.audit(f)
        self.assertEqual(r['SEC-05']['status'], 'FAIL')

    def test_profile_conflict_shows_booleans_but_not_secrets(self):
        r, _, _, _ = self.audit(self.with_profiles(
            profile('A', ('com.apple.loginwindow', {'SHOWFULLNAME': True, 'PasswordHint': True})),
            profile('B', ('com.apple.loginwindow', {'SHOWFULLNAME': False, 'PasswordHint': False}))))
        details = {i['name']: i['detail'] for i in r['PRF-01']['items']}
        self.assertEqual(details['SHOWFULLNAME (com.apple.loginwindow)'], 'A=true, B=false')
        self.assertEqual(details['PasswordHint (com.apple.loginwindow)'], 'A=<set>, B=<set>')

    def test_privacy_deny_in_another_profile_cancels_the_grant(self):
        allow = profile('Allow', (TCC, {'Services': {'SystemPolicyAllFiles': [
            {'Identifier': 'com.apple.Terminal', 'Allowed': True}, {'Identifier': 'com.teamviewer.TeamViewer', 'Authorization': 'Allow'}]}}))
        deny = profile('Deny', (TCC, {'Services': {'SystemPolicyAllFiles': [
            {'Identifier': 'com.apple.Terminal', 'Allowed': False}, {'Identifier': 'com.teamviewer.TeamViewer', 'Authorization': 'Deny'}]}}))
        r, _, _, _ = self.audit(self.with_profiles(allow))
        self.assertEqual((r['PRF-04']['status'], r['PRF-06']['status']), ('FAIL', 'FAIL'))
        r, _, _, _ = self.audit(self.with_profiles(allow, deny))
        self.assertEqual((r['PRF-04']['status'], r['PRF-06']['status']), ('PASS', 'PASS'))

    def test_screen_recording_entries_are_not_grants(self):
        r, _, _, _ = self.audit(self.with_profiles(profile('PPPC', (TCC, {'Services': {'ScreenCapture': [
            {'Identifier': 'com.teamviewer.TeamViewer', 'Authorization': 'AllowStandardUserToSetSystemService'},
            {'Identifier': 'com.philandro.anydesk', 'Authorization': 'Allow'}]}}))))
        self.assertEqual(r['PRF-06']['status'], 'PASS')

    def test_every_command_has_a_time_limit(self):
        source = SCRIPT.read_text()
        self.assertEqual(source.count('const LIMIT = 60;'), 1)
        harness = self.dir / 'limit.js'
        harness.write_text(source.replace('const LIMIT = 60;', 'const LIMIT = 1;').replace('function run(argv)', 'function unusedRun(argv)')
                           + "\nfunction run() { return JSON.stringify([sh('/bin/sleep 4').rc, sh('/bin/echo fine').out]); }\n")
        p = subprocess.run(['/usr/bin/osascript', '-l', 'JavaScript', str(harness)], capture_output=True, text=True, timeout=30)
        self.assertEqual(json.loads(p.stdout), [142, 'fine'], p.stderr)

    def test_report_is_never_readable_by_others_while_it_is_written(self):
        assets = self.dir / 'assets.json'
        assets.write_text(json.dumps({'css': 'x' * 30_000_000}))
        out = self.dir / 'out'
        out.mkdir()
        fixture = self.dir / 'fixture.json'
        fixture.write_text(json.dumps(good()))
        modes, done = set(), threading.Event()

        def watch():
            while not done.is_set():
                for entry in os.scandir(out):
                    try:
                        modes.add(entry.stat(follow_symlinks=False).st_mode & 0o777)
                    except FileNotFoundError:
                        pass
        watcher = threading.Thread(target=watch)
        watcher.start()
        try:
            p = subprocess.run(['/bin/sh', '-c', 'umask 022; exec "$@"', 'sh', '/usr/bin/osascript', '-l', 'JavaScript', str(SCRIPT),
                                '--fixture', str(fixture), '--assets', str(assets), '--html', str(out / 'r.html')],
                               capture_output=True, text=True, timeout=60, env=ENV)
        finally:
            done.set()
            watcher.join()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual({oct(m) for m in modes}, {'0o600'})


STUBS = {
    'sudo': """#!/bin/bash
echo "sudo $1 $2" >> "$TEST_ROOT/sudo-calls.txt"
[ -n "$SUDO_REFUSES" ] && exit "$SUDO_REFUSES"
[ "$1" = -k ] && shift
[ "$1" = -v ] && exit 0
[ $# -gt 0 ] && exec "$@"
exit 0
""",
    'osascript': """#!/bin/bash
while [ $# -gt 0 ]; do [ "$1" = --html ] && OUT="$2"; shift; done
echo partial > "$OUT.tmp"
touch "$TEST_ROOT/audit-started"
sleep "${AUDIT_SECONDS:-0}"
[ -n "$AUDIT_FAILS" ] && exit 1
mv "$OUT.tmp" "$OUT"
echo '30 of 30 checks passed'
""",
    'codesign': """#!/bin/bash
[ "$1" = --verify ] && [ -n "$APP_WAS_CHANGED" ] && exit 1
[[ " $* " = *" --strict "* ]] && [ -n "$ICLOUD_FINDER_TAG" ] && exit 1
echo "TeamIdentifier=not set" >&2
""",
    'open': '#!/bin/bash\nexit 0\n',
}


class LauncherTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        self.resources = self.root / 'App.app/Contents/Resources'
        self.scratch = self.root / 'scratch'
        for d in (self.resources, self.scratch, self.root / 'home', self.root / 'bin'):
            d.mkdir(parents=True)
        text = LAUNCHER.read_text().replace('/private/tmp/JamfSecurityAudit.', f'{self.scratch}/JamfSecurityAudit.')
        for name, body in STUBS.items():
            stub = self.root / 'bin' / name
            stub.write_text(body)
            stub.chmod(0o755)
            self.assertIn(f'/usr/bin/{name}', text)
            text = text.replace(f'/usr/bin/{name}', str(stub))
        (self.resources / 'run.command').write_text(text)
        shutil.copy(HERE / 'report_assets.json', self.resources)

    def tearDown(self):
        self.tmp.cleanup()

    def launch(self, interrupt=False, **settings):
        settings.update(HOME=str(self.root / 'home'), TEST_ROOT=str(self.root), TERM='dumb')
        pid, main = pty.fork()
        if pid == 0:
            signal.signal(signal.SIGINT, signal.SIG_DFL)
            os.execve('/bin/bash', ['bash', str(self.resources / 'run.command')], dict(os.environ, **settings))
        output = bytearray()

        def drain():
            while True:
                try:
                    chunk = os.read(main, 4096)
                except OSError:
                    return
                if not chunk:
                    return
                output.extend(chunk)
        reader = threading.Thread(target=drain)
        reader.start()
        deadline = time.monotonic() + 20
        if interrupt:
            while not (self.root / 'audit-started').exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            os.write(main, b'\x03')
        while reader.is_alive() and b'Press Return' not in output and time.monotonic() < deadline:
            time.sleep(0.02)
        os.write(main, b'\n')
        reader.join(timeout=10)
        if reader.is_alive():
            os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
        os.close(main)
        log = self.root / 'sudo-calls.txt'
        calls = log.read_text().splitlines() if log.exists() else []
        reports = list((self.root / 'home/Library/Logs/JamfSecurityAudit').glob('*.html'))
        return output.decode(errors='replace'), calls, reports

    def test_admin_run_asks_once_never_caches_and_leaves_nothing_behind(self):
        output, calls, reports = self.launch()
        self.assertEqual(len(calls), 1, calls)
        self.assertTrue(calls[0] == 'sudo -k /bin/sh', calls)
        self.assertEqual([p.read_text() for p in reports], ['partial\n'])
        self.assertEqual(reports[0].stat().st_mode & 0o777, 0o600)
        self.assertIn('30 of 30 checks passed', output)
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_icloud_finder_tag_does_not_block_the_admin_run(self):
        _, calls, reports = self.launch(ICLOUD_FINDER_TAG='1')
        self.assertEqual((len(calls), len(reports)), (1, 1))

    def test_changed_app_never_asks_for_the_password(self):
        output, calls, reports = self.launch(APP_WAS_CHANGED='1')
        self.assertEqual((calls, len(reports)), ([], 1))
        self.assertIn('will not ask for the admin password', output)

    def test_ctrl_c_during_the_admin_run_cleans_up(self):
        output, calls, reports = self.launch(interrupt=True, AUDIT_SECONDS='8')
        self.assertEqual(list(self.scratch.iterdir()), [])
        self.assertEqual(reports, [])
        self.assertIn('Audit cancelled', output)
        self.assertEqual(len(calls), 1, calls)

    def test_refused_or_interrupted_password_runs_the_reduced_audit(self):
        for number, code in enumerate(('1', '130'), start=1):
            output, _, reports = self.launch(SUDO_REFUSES=code)
            self.assertEqual(len(reports), number, code)
            self.assertIn('No admin password', output)
            time.sleep(1)

    def test_failed_admin_audit_reports_no_report(self):
        output, _, reports = self.launch(AUDIT_FAILS='1')
        self.assertEqual(reports, [])
        self.assertIn('No report was written', output)
        self.assertNotIn('No admin password', output)
        self.assertEqual(list(self.scratch.iterdir()), [])


if __name__ == '__main__':
    unittest.main()
