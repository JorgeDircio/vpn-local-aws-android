# VPN Local AWS (Android)

Fork of [OpenVPN for Android (ics-openvpn)](https://github.com/schwabe/ics-openvpn) that can
connect to **AWS Client VPN endpoints that use SAML / SSO** (`auth-federate` in the `.ovpn`),
which the normal OpenVPN apps cannot do.

## Changes compared to ics-openvpn

* `main/src/main/cpp/openvpn` is vendored (not a submodule) with the AWS protocol changes
  (bigger buffers, 32 bit string lengths in key method 2). The diff is in
  `misc/openvpn-aws-saml.patch`, ported from
  [aws-vpn-client](https://github.com/aws-vpn-client/aws-vpn-client).
* `AwsSaml.java`: the SAML login flow
  1. connects with `N/A` / `ACS::35001`,
  2. reads the `AUTH_FAILED,CRV1:...` reply and opens the SSO URL in the browser,
  3. receives the `SAMLResponse` on `http://127.0.0.1:35001`,
  4. connects again to the same server IP with `CRV1::<sid>::<SAMLResponse>`.
* `ConfigParser` understands `auth-federate`; `VpnProfile` pins the server IP.
* Own application id (`com.vpnlocal.awsclientvpn`) so it installs next to other VPN apps.

## Build

GitHub Actions builds `assembleUiOvpn2Release` on every push to `main` and publishes the APK
in the `latest` release.

## Use

1. Install the APK (allow installing from unknown sources).
2. Import the `.ovpn` that AWS gives you (the `+` button, *Import*).
3. Tap the profile. The browser opens the company SSO login.
4. After logging in, the page says you can close it. Go back to the app: it connects.
