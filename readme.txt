=== Kwistech Secure ===
Contributors: kwistech
Tags: security report, client report, two-factor authentication, login security, hardening
Requires at least: 6.2
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.8.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

One-page security report for your clients, plus two-factor sign-in, login lockout and ten more protections. Free, no account, no tracking.

== Description ==

Kwistech Secure protects a WordPress site and gives you a one-page security report to show for
it. Print the report or save it as a PDF for a client, a manager or your own records.

It is made for people who look after websites for others: web designers, freelancers and small
agencies. It works just as well on your own site. There is no account, no dashboard elsewhere
and nothing to connect.

**The site report** shows, on one page:

* whether every administrator needs a code to sign in
* whether WordPress, plugin and theme updates are waiting
* how many administrator accounts exist, and how many have not signed in for 90 days (up to 200
  accounts are checked)
* whether the site uses an encrypted connection
* the state of all twelve protections below
* what the report does not cover

You can add who it is for and who prepared it before printing. Usernames, email addresses,
version numbers, other sign-in plugins and a custom sign-in address are left out, because reports get forwarded. When
the plugin cannot confirm something, the report says unknown.

Everything happens on your own server, using what WordPress already gives you. This is not a
firewall, not a malware scanner and not a service.

**Twelve controls, each independently switchable, each logged when it changes:**

* **Two-factor sign-in** — RFC 6238 authenticator codes with one-time recovery codes. Detects
  an existing 2FA plugin and stays out of the way rather than fighting it.
* **Login rate limiting** — counts failures by IP address *and* by username, so a password
  sprayed across many accounts from one host and one account attacked from a botnet are both
  caught. Usernames are stored only as a salted hash. A separate setting gives a
  wrong username and a wrong password the same message, and the password-reset form the same
  answer whether or not the account exists.
* **HTTPS for wp-admin and sign-in** — applied only when this site appears to work over HTTPS,
  to avoid a redirect loop on a site without a certificate.
* **Custom sign-in address** — moves `/wp-login.php`. Tests the new address before saving it
  and provides a break-glass constant, because the obvious way to implement this is also the
  obvious way to lock yourself out.
* **File editor disabled** — removes the most direct path from a stolen administrator session
  to arbitrary code execution.
* **XML-RPC off** — closes a long-standing brute-force amplifier that most sites never use.
* **Application password inventory** — reports how many exist per user, never their values.
  They bypass two-factor, and most people have forgotten the ones they created.
* **Version fingerprints removed** — generator tags, feed generators, `X-Powered-By`.
* **Username discovery blocked** — `?author=1` scans, the REST user list, the user sitemap
  and oEmbed author fields all stop answering anonymous callers. Author archives at their own
  address keep working, and so does everything a signed-in editor needs. The control also
  reports when an account's display name *is* its username, because when that is true the
  byline gives the game away regardless.
* **Security response headers** — `X-Content-Type-Options`, `X-Frame-Options`,
  `Referrer-Policy` and `X-Permitted-Cross-Domain-Policies`, and never overwriting one your
  server or CDN already sends. Deliberately no CSP: any policy that leaves wp-admin usable
  needs `unsafe-inline`, which does not stop the attack CSP exists to stop.
* **Enforced password policy** — a minimum length, and a refusal of passwords containing the
  username or the site name, applied server-side when a password is set or reset. WordPress
  itself only shows a strength meter next to a "confirm use of weak password" checkbox.
* **`unfiltered_html` restricted** — via a capability filter rather than the all-or-nothing
  constant, so administrators keep the workflows they need.

**An append-only activity log** records every setting change with the old value, the new
value, who made it, from what address, and when. There is no edit path and no single-row
delete; the only removal is the scheduled retention sweep, which logs itself.

**A cyber insurance questions page** lists seven things insurers often ask about a website, such
as multi-factor sign-in, updates, backups and who has access. Each shows what your site can
answer today and what you need to find out yourself. When the plugin cannot know, it says
unknown and why.

= What it does not do =

Being clear about this matters more than the feature list:

* It does not scan for malware, and a clean install proves nothing about whether you are
  infected.
* It does not filter traffic. It is not a WAF and cannot stop an attack in progress.
* It does not patch anything. It reports on outdated core and plugins; updating is yours.
* It cannot protect against someone who already has your administrator password *and* your
  second factor.

= Privacy =

This plugin makes **no third-party network request of any kind**. There is no account, no
registration, no telemetry, no usage reporting, no licence check, and no remote access. It
does not phone home because there is nowhere for it to phone.

Two requests are made, both to your own website address: an HTTPS request to your home page
to check whether a security header is present, and a one-off request to a new sign-in address
to confirm it works before saving it. Neither carries anything about you.

Data stored, all locally: the activity log (400 days), failed sign-in attempts with usernames
hashed (30 days), and encrypted two-factor secrets in user meta until you turn the feature
off. Deleting the plugin removes all of it.

= Optional paid add-on =

A separate plugin, **Kwistech Secure — Insurance Evidence Pack**, makes a longer, dated
PDF and a matching JSON file. It also lists the accounts, the backup details you enter and the
exceptions you accepted, for a client, an insurer or a broker. One licence covers one site. It is sold at
[kwistech.ca](https://kwistech.ca/kwistech-secure), where you can read a full sample report,
and is not required for anything here.

Everything described on this page is free, works without it, and always will. This plugin
contains no locked functionality.

== Installation ==

1. Upload the plugin through **Plugins → Add New → Upload Plugin**, or install it from the
   directory.
2. Activate it. Ten of the twelve controls switch on immediately at safe defaults.
3. Open **Kwistech Secure → Hardening** and decide on the two that need a decision from you: the
   custom sign-in address and two-factor enforcement. Both default to off, deliberately —
   enabling either without preparation can lock you out of your own site.

No configuration file to edit, no keys to obtain, no account to create.

== Frequently Asked Questions ==

= Will this lock me out? =

Two controls can, and both are built to make that hard. The custom sign-in address makes a
real request to the new address before saving it, and refuses to save if it does not answer;
if the check cannot run, you must tick an acknowledgement, and that choice is recorded.
Two-factor enforcement cannot be switched on until at least one administrator has enrolled,
because requiring codes before anyone has an authenticator locks out everybody at once.

If you are locked out anyway, add `define( 'KWISTECH_SECURE_DISABLE_LOGIN_SLUG', true );` to
`wp-config.php` and `/wp-login.php` works again immediately.

= Does it conflict with my existing security plugin? =

It detects other two-factor plugins and steps aside rather than running a second
implementation. For firewall and scanning plugins there is no overlap — this one does neither.
Switch off any individual control that duplicates something you already have.

= Can I give the report to my clients? =

Yes, that is what it is for. Open **Kwistech Secure → Site Report**, type who it is for and who
prepared it, then print it or choose "Save as PDF". The names are not saved. The report describes
the website at that moment, so make a new one each time.

= Is the free report a trial of the paid one? =

No. It is complete, has no watermark and does not expire. The paid add-on is a different, longer
document.

= My insurer or a client asked how my website is secured. Does this help? =

It helps you put common controls in place, such as two-factor sign-in for administrators, and
the dashboard shows which ones are on. **Kwistech Secure → Insurance Questions** goes through
seven common questions and shows what your site can answer for each. The activity log records who changed a setting and
when. It covers your WordPress site only: questions about email, laptops, staff or your
network need answers from elsewhere, and no plugin can promise that an insurer will be
satisfied.

= Does it slow the site down? =

The hardening controls are filters and capability checks with no database work on a normal
page load. Nothing runs on the front end except the header changes.

= Does it work on multisite? =

The code paths exist and have never been run on a real network. Treat multisite as
unsupported rather than broken.

= What happens to my data if I uninstall it? =

Deleting the plugin removes its options, both database tables, the scheduled job, and every
user meta key it set, including two-factor secrets and recovery codes. Deactivating changes
nothing. Constants you added to `wp-config.php` by hand are left alone, because this plugin
never edits that file.

= Is the source readable? =

Yes, deliberately. No minified files, no bundled dependencies, no build step, no obfuscation.
A security plugin you cannot read is a security plugin you cannot check.

== Screenshots ==

1. The dashboard. Every control with its current state, read live from the site rather than
   from what you switched on -- a control can be enabled and still report that it is not
   doing anything, and it says so.
2. The hardening screen. Each control explains what it does, what it costs you, and what it
   does not protect against.
3. The activity log. Append-only, with the old and new value of every change, who made it
   and from where. It cannot be edited or deleted from the admin.
4. The site report. One page to print or save as a PDF for a client.

== Changelog ==

= 1.8.0 =
* New **Site Report** screen. One page that shows how the site is protected today, to print or
  save as a PDF for a client. It is free and complete, saves nothing and contacts nobody.
* It leaves out usernames, email addresses, version numbers and a custom sign-in address.
* The screen ends with a short note and a link about the paid add-on. It is not printed, and it
  is hidden if you have the add-on or have chosen "do not show this again".
* Fixed: WordPress's password-reset form still showed whether an account exists, although the
  setting "one identical message" promised otherwise. A known and an unknown name now get the
  same answer. While that setting is on, the activity log says when a reset email was not sent.
* Fixed: the settings form refused a custom sign-in address even when it worked, because its test
  of the address never got an answer. A site in a folder such as `example.com/blog` works too.
* Fixed: with a custom sign-in address, the sign-in form and the link in a password-reset email
  opened an error page. If that locked you out, see "Will this lock me out?" for the line that
  brings `/wp-login.php` back, then update.
* Fixed: a refusal of a password reset by another plugin could be ignored. It now counts.

= 1.7.0 =
* New **Insurance Questions** screen. It lists seven things cyber insurers often ask about a
  website and shows what this site can answer, what needs attention and what you have to find
  out yourself. It is free and complete, saves nothing and contacts nobody.
* The screen ends with one sentence and a link about the paid report. It is hidden if you have
  the add-on or have chosen "do not show this again" on the dashboard notice.
* Tested with WordPress 7.2.

= 1.6.1 =
* Fixed the dashboard stating "Nine local hardening controls" while listing twelve. The
  sentence had been left behind when 1.4.0 added three controls. It is now counted from the
  control registry rather than written into the copy, so it cannot drift again.
* Added captions for the screenshots in the plugin directory.

= 1.6.0 =
* Every option, user meta key, database table and scheduled job this plugin stores has moved
  from the `kws_` prefix to `kwistech_secure_`. Three characters is below the four-character
  minimum the plugin directory asks of a prefix, and it was the one part of the plugin still
  using the short form. **Your data is migrated automatically** the first time an administrator
  loads a wp-admin page after upgrading: settings, audit log, login history, two-factor
  enrolment and recovery codes all carry across. Tables are renamed rather than copied, so no
  audit entry is lost.
* If you read this plugin's data directly -- a WP-CLI script, a dashboard widget, a database
  query -- update it to the new names. `kws_settings` is now `kwistech_secure_settings`, the
  audit table is now `{prefix}kwistech_secure_audit_log`, and the daily job is now
  `kwistech_secure_daily_maintenance`.
* The key used to encrypt two-factor secrets at rest is rotated as part of the same change.
  This is transparent: existing secrets are still read under the previous key, so your
  authenticator app keeps working and there is nothing to re-enrol.
* Removed the cleanup that deleted two retired database tables and a retired encrypted
  credential left over from a payment feature that was never released. No installation has
  ever held that data, so the code deleted something that could not exist.
* The add-on notice introduced in 1.5.0 is now four lines instead of twelve, and appears only
  on this plugin's dashboard rather than on all four of its screens.
* Reading a submitted form field now requires that the capability and nonce check has already
  passed, enforced in code rather than by convention. No behaviour changes for anyone using
  the plugin normally; it closes the gap where a handler added in future could forget the
  check.
* Requires the Insurance Evidence Pack add-on 1.2.0 or newer, if you use it. Older add-on
  versions keep working but will not have their own data migrated.

= 1.5.0 =
* Added a one-off notice on this plugin's own screens introducing the Insurance Evidence Pack
  add-on. It appears nowhere else in wp-admin, never appears if the add-on is installed, is
  dismissed permanently and per-user, is styled as information rather than as a warning, and
  loads nothing from anywhere. Developers and agencies can switch it off with the
  `kwistech_secure_show_addon_notice` filter.
* Fixed a test-isolation bug where the active-plugin cache leaked between unit tests.

= 1.4.0 =
* **Three new hardening controls, taking the total to twelve.** All three default to on; none
  of them can lock you out.
  * *Block username discovery.* Closes `?author=N` scans, `/wp-json/wp/v2/users`, the user
    sitemap and oEmbed author fields to anonymous visitors. This was a known gap, recorded in
    the threat model as accepted residual R-5. Refusing to confirm usernames at the sign-in
    form while handing the list out over REST was never a coherent position.
  * *Security response headers.* Four of them, and it will not overwrite a header your server
    or CDN already sends.
  * *Enforced password policy.* Minimum length, and no passwords containing the username or
    the site name. Separators and case are ignored on both sides of that comparison, so
    "Test-Site-2026" is caught for a site called "Test Site". Existing passwords are stored as
    hashes and cannot be assessed; the policy applies from the next time each one is set.
* Added a regression test that the hardening form and its save handler agree on the field
  list. An unchecked checkbox submits nothing, so a field rendered but not read back is
  silently switched off on every save — a bug that only surfaces as "this setting will not
  stay on", and precisely the mistake a three-control release invites.

= 1.3.0 =
* Renamed from "Kwistech WP Secure" to "Kwistech Secure". "WP" is a restricted term that
  cannot appear in a plugin name or slug, so the old name could never have been published.
  The plugin folder is now `kwistech-secure`; if you installed 1.2.0 by hand, delete the old
  `kwistech-wp-secure` folder after upgrading or WordPress will run both copies at once.
  Settings, audit log and login history are untouched -- they are keyed independently of the
  folder name and carry across.
* Extension hooks renamed to match the new slug: `kws_dashboard_cards`,
  `kws_settings_panels`, `kws_admin_notices` and `kws_admin_notice_messages` become
  `kwistech_secure_*`. The opt-out constant `KWS_DISABLE_LOGIN_SLUG` becomes
  `KWISTECH_SECURE_DISABLE_LOGIN_SLUG`. Update the add-on to 1.1.0 at the same time.
* Now requires WordPress 6.2, up from 6.0. Table names in the audit log and login-attempt
  queries are passed through `$wpdb->prepare()` as `%i` identifier placeholders rather than
  interpolated into the SQL string. The old form was safe -- the names were built from
  `$wpdb->prefix` plus a literal -- but "safe because you can read the surrounding code"
  is weaker than "cannot be otherwise", and it needed a static-analysis suppression on every
  query to say so. `%i` arrived in WordPress 6.2.

= 1.2.0 =
* Split into two plugins. The evidence pack is now a separate paid add-on distributed from
  kwistech.ca; this plugin contains no locked functionality and never will.
* Added extension points so add-ons attach through documented hooks rather than patching.
* Settings screen now explains what is stored and for how long, instead of offering a
  retention control that governed data this plugin no longer owns.
* Renamed for clarity. The plugin folder and all settings are unchanged; nothing to migrate.

= 1.1.0 =
* Removed the payment layer entirely. No webhook, no outbound third-party request, no stored
  credential.
* Every entry point is now a capability-checked, nonce-protected wp-admin request.

= 1.0.1 =
* Fixed admin styles being served from cache after an update.

= 1.0.0 =
* Initial release.

== Upgrade Notice ==

= 1.8.0 =
Fixes the custom sign-in address, which could open an error page, and the password-reset form,
which showed whether an account exists. Adds a free one-page site report for clients.

= 1.7.0 =
Adds a free screen showing how this site would answer common cyber insurance questions. No
change to any hardening control, setting or stored data.

= 1.6.1 =
Corrects the number of controls stated on the dashboard. No change to any hardening control,
setting or stored data.

= 1.6.0 =
Renames every stored option, table and scheduled job to a longer, directory-compliant prefix.
Your data is migrated automatically on the first wp-admin page load. If your own code reads this
plugin's data, see the changelog. Update the paid add-on too if you use it.

= 1.5.0 =
Adds a dismissible notice on this plugin's own screens describing the paid evidence-pack
add-on. It shows nowhere else, never shows if you already have the add-on, and stays gone once
dismissed. No change to any hardening control.

= 1.4.0 =
Three new controls, all on by default and none able to lock you out: username-discovery
blocking, security response headers, and an enforced minimum password length. Existing
settings are untouched. Review them under Kwistech Secure, Hardening.

= 1.3.0 =
Renamed. The folder is now kwistech-secure. If you installed 1.2.0 from a zip, delete the old
kwistech-wp-secure folder or WordPress runs both copies. Settings and audit log carry across.
Update the Insurance Evidence Pack too: its hook names changed.

= 1.2.0 =
Hardening is unchanged and needs no action. If you use the evidence pack, install the separate
Insurance Evidence Pack plugin from kwistech.ca — your licence key and existing packs carry
over untouched.
