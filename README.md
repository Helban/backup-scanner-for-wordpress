# Backup Scanner for WordPress

Checks a WordPress backup (a zip, a .tar or a .tar.gz, or its database dump on its own) in the
browser before you run the copy on your own computer. The file is read in the tab. There is no server to upload it to.

It exists because of one job offer. A "client" sent a site export and asked for it to be run
locally. A file in `mu-plugins` renamed a 4.6 MB "JPEG" from uploads to `.exe` and started it.
Core and plugins matched the wordpress.org checksums byte for byte, so a checksum tool alone
would have said the copy was fine. The write-up is at
https://helban.dev/en/case-studies/fake-wordpress-backup-malware/.

It runs at https://helban.dev/en/wp-backup-scanner/ and, in Polish, at
https://helban.dev/skaner-kopii-wordpress/. Both pages serve the files of `scanner/` from this
repository, and `verify_live.py` lets you check that they do.

This README is the short version. [`docs/rules.md`](docs/rules.md) says how each check
decides and what was measured to back it.

## What leaves your browser

Only a worker touches bytes from the archive, and the browser gives that worker no network
at all (`Content-Security-Policy: connect-src 'none'` on its response).

To compare the copy with wordpress.org and look up known vulnerabilities, the page sends the
names and versions of WordPress, plugins and themes to api.wordpress.org,
downloads.wordpress.org and www.wpvulnerability.net, and to no other host. Every request is a
line in the scan log. One switch turns the comparison and the lookup off; with it off, nothing
at all leaves the page. A test puts a marker into a file name, PHP code and the database dump
and fails if the marker shows up in any request
([details](docs/rules.md#how-the-page-keeps-its-promise)).

## What it checks

- A file whose content does not match its name: a program, a shortcut or a script behind an
  image or text extension, PHP inside a picture, a font, a film or a PDF, PHP in uploads, a
  symlink, a path that climbs out of the folder. A file named like an image that does not start like any image
  format is amber, whatever it is. Names like `photo.php.jpg` are red.
  ([files and names](docs/rules.md#files-and-names))
- PHP lying where WordPress loads no code from, such as a cache or backup folder: amber, one
  line per folder.
- Archives inside the copy. Zips, tars and .tar.gz files are opened one level deep and get the
  same checks. The end
  of every picture, font, film, sound file and PDF is read for a zip glued behind it, and the
  whole file for a program hidden inside it.
  ([archives](docs/rules.md#archives-inside-the-copy))
- The zip itself, read by a strict parser of its own: two entries with one name, a header that
  disagrees with the table of contents, a second zip in the comment. Names are read the way
  unzip programs write them, so `mu-plugins/./loader.php` is a mu-plugin.
  ([details](docs/rules.md#how-the-zip-itself-is-read))
- A .tar or .tar.gz gets the same checks as a zip. Its first bytes decide the format, not its
  name, except that a file named `.tar`, `.tar.gz` or `.tgz` is never read as a database dump.
  A .tar.gz is never held unpacked: one pass keeps a resume point every 4 MB and a file is
  read from the nearest one. The scanner vouches for one form of tar: the headers that GNU tar,
  bsdtar, busybox tar and Python's tarfile all read alike, which is what the usual writers
  produce (53 of 79 honest test archives; the rest hold sparse files, GNU incremental dumps or
  volume labels). An archive that leaves that form is red, with the byte where it does. Within
  the form, every file any of the four programs wrote from 398 test archives was on the list
  under that name with that data. Where the programs disagree, the finding also says how: a
  damaged header that GNU tar and bsdtar skip (the files behind it are checked too), data behind
  a single empty block that busybox tar unpacks, a link that declares data of its own, a file
  that is a tar and a zip at once. ([details](docs/rules.md#how-a-tar-is-read))
- Core and plugin files are checked against the official checksums of wordpress.org. A changed
  core or plugin file is red; a file that matches is the official one and its other findings
  are dropped. Backups split into parts, as UpdraftPlus makes them, are
  understood too. ([details](docs/rules.md#comparison-with-wordpressorg))
- Known vulnerabilities of the core, plugins and themes, from wpvulnerability.net, and
  plugins that wordpress.org has closed. They get a list of their own and never count as red or
  amber. ([details](docs/rules.md#known-vulnerabilities))
- PHP code, read with a tokenizer checked against PHP 8.4's own on 35,771 files: ways to
  start a program (`exec()` and its relatives, callbacks, hooks, names put together at run
  time), renaming files to program names, code that decodes and runs itself, writing an
  administrator account. ([details](docs/rules.md#php-code))
- Code that WordPress loads by itself: `wp-config.php`, `.maintenance`, mu-plugins, the
  thirteen drop-ins and language files that hold more than texts. The rules are strictest
  there, and the page lists such files for you to read, whatever the rules found: up to 300 of
  them, then a count of the rest.
  Such a file that is too large or too slow to read as code, or that cannot be unpacked at all
  (encrypted, damaged), is red, because it would run unread.
  ([details](docs/rules.md#code-that-wordpress-loads-by-itself))
- Server settings in `.htaccess`, `.user.ini` and `php.ini`: a picture handed to PHP or run
  as a program, a file prepended to every request, server-side includes switched on, redirects
  to other hosts. ([details](docs/rules.md#server-settings))
- The database dump: `eval` of `base64_decode`, a program, PHP, an archive or zlib data (what
  PHP's `gzcompress` writes) kept in a row as base64 text, an option holding 1,024 base64 letters
  or more whose name (its first 8 characters) no text file of the copy mentions, PHP kept by snippet
  plugins, scripts loaded from other hosts, text written for an AI assistant that reads the copy. A `.sql` file
  is read as it is, a `.sql.gz` and
  UpdraftPlus's `-db.gz` are unpacked on the way, every gzip member of the latter and not only
  the first. A dump dropped on the page by itself gets the same checks, except whether its active
  plugins are in the copy and whether a file names its options, which need the copy; the report
  says so. A copy that holds no code of a plugin, a theme or WordPress itself where WordPress keeps
  it, such as a backup of the database alone, gets a "Not checked" line about such options instead.
  Base64 here means the standard alphabet (`A-Z`, `a-z`, `0-9`, `+`, `/`): any other character
  ends a run, so base64url (`-`, `_`) and bcrypt's alphabet (`.`) come apart into shorter runs,
  and a run under 32 letters (24 bytes) is not judged. A finding about a file kept as base64
  gives the place of the first such row in the dump, how many letters it judged and how many
  bytes they decode to (a run longer than 768 letters is judged by its first 768, and the
  finding says the run goes on), and quotes up to 60 bytes before the base64. It also shows the
  first bytes the base64 decodes to, and for zlib what the trial unpacked, so the row can be
  found and checked by hand. A row can hold a login or a password hash, so the page draws the
  quote and the bytes only after a click, and the masked report keeps only the table, the place
  and the size. A row of a table of user accounts (a name ending in `users` or `usermeta`, any
  prefix) is never quoted at all, on the page or in any report: those tables hold password
  hashes, reset keys and session tokens in whatever format a hasher plugin picks, so the scanner
  keys on the table and not on the shape of a hash. Rows are not split into columns, so the whole
  row is left out. Neither is a row whose table the scanner cannot read (an `UPDATE`, rows after
  a statement closed with `;`, a name in a form the reader does not take), since it could be an
  account's. The table is read from the `INSERT` as mysqldump, MariaDB's dump, UpdraftPlus,
  phpMyAdmin and Sequel Ace write it, names in backticks, in double quotes or bare. Two known
  shapes still give the wrong table, and then the row is quoted behind the button: a line
  holding a statement and then an `INSERT`, and lines that end in a lone carriage return. None of
  the dumps of mysqldump 8.4, mariadb-dump 11.4 and phpMyAdmin 5.2 read for this check has either.
  ([details](docs/rules.md#the-database))
- Files from attacks described in public, matched by SHA-256 (`scanner/indicators.js`). The
  zip the original attack was sent in is on the list too, found in the copy or as the file you
  drop on the page. ([details](docs/rules.md#known-attacks))

## What the colours mean

Red means do not run this copy until you know what that file is. Amber means read that file.
"Not checked" is a list of its own: what the scanner could not look at and why (an encrypted
entry, an archive it does not open, a limit reached). Code that WordPress loads by itself is
the exception: there a file the scanner could not read is red. "Not checked" is never folded
into "nothing found", and a result with no findings is not shown in green or called clean.

## The result

Under the verdict the page says what the result rests on: what was compared with
wordpress.org and what only the rules judged, how many of the red findings come from rules
alone (a rule can be wrong about honest code, a failed comparison cannot), and which files
always run. A finding from code or from a settings file shows the line it points at. A finding
about the database keeps its quote behind the button "Show the database quote": the row goes into
the page on that click and leaves it on the next, so a saved page or a screenshot of the result
holds no row unless you showed it, or switched masking off and copied the report (when the
browser refuses the clipboard, the report appears in a box on the page). A row of a table of user
accounts, or of a table the dump does not name, has no button and is in no report, masked or not. A file with a red finding shows its SHA-256, so it can be looked up or reported without handing the
file to anyone; a finding inside a zip found in the copy shows the hash of that zip.

The report can be copied as text or downloaded as JSON. Unless you switch masking off, e-mail
addresses in it are masked (`j***@example.com`), and the rows a database finding would quote, with
what they decode to, are left out; the finding keeps its place in the dump. A file name or a quoted
line can carry somebody's address, a database row a login or a password hash, and reports get
pasted into tickets. Masked or not, the report quotes the archive only where a finding does; the
page draws the first 600 findings, and the rest are in the report alone.

The button "Show me on an example" builds a small copy in the browser and scans it like any
file: a "photo" that starts like a Windows program (two letters and zeros), a mu-plugin whose
text would rename and start it, one plugin file that differs from wordpress.org. No server
holds that archive.

The sentences exist in English and in Polish (`scanner/messages-en.js`,
`scanner/messages-pl.js`), each written on its own. A page marked `lang="pl"` gets the Polish
ones.

## What it does not catch

- A payload that has to be decoded before it shows: encrypted, packed into the pixels of a real
  picture, split across PHP variables and glued at run time, or fetched from the database in a
  form the dump check does not decode. The scanner looks for the code that would decode it, and
  flags `gzinflate(base64_decode(...))` as a shape without unpacking it.
- A way of starting a program that is not on its list. That is why the mu-plugins and drop-ins
  are listed for you to read. The list stops at 300 files and counts the rest, so a copy with
  more has to be read in its folders.
- Most of what a database can hide: administrator accounts added by hand, scheduled tasks, code
  kept in a row encrypted or packed with `gzdeflate` before its base64, or PHP without `<?php`.
  zlib data is named once its first 64 bytes unpack (and its checksum is right, when the stream
  ends inside them and the checksum is there), but what it holds is not read. One copy gets
  1,024 trial unpackings, all its dumps together; once runs that start like zlib have used them
  up, zlib is no longer looked for, and each dump left unchecked that way says so. A button under
  the verdict then scans the file again with a fresh budget that starts at the first run left
  untried; the whole copy is read again, since a packed dump cannot be entered in the middle.
  Each pass moves on by 1,024 candidates, so a copy built with a million decoys needs nearly a
  thousand passes. A pass checks that it meets as many runs before the stop as the pass before,
  and then a run at the stop; when it does not, it says the trials could not be resumed and
  offers no further pass. It counts those runs and does not compare them, so a file changed
  between passes in a way that keeps the count and the stop is not caught. A dump packed any
  other way than gzip is not read: inside a zip (`.sql.zip`) it is only named, and `.sql.bz2`
  or UpdraftPlus's encrypted `.gz.crypt` is not opened.
- Encrypted or unknown base64 kept in an option, when a file of the copy names the start of the
  option's name. That includes the loader that reads it (the loader is then judged as code), a
  name that starts like one WordPress or a plugin of the copy uses (`_transient_`, `widget_`), a
  value under 1,024 letters, and a row in a shape the reader does not read (`INSERT ... SET`, an
  `UPDATE`, a value computed in the statement). Measured on seven honest copies, five fresh ones and one site of 54
  plugins before and after 32 of them were uninstalled: the finding never fired; sites with years
  of licence keys and connected accounts were not measured.
  ([details](docs/rules.md#an-option-nobody-names))
- Code WordPress loads by itself from folders that `wp-config.php` moves elsewhere
  (`WP_CONTENT_DIR`, Bedrock's `app/`). There it is judged as code that cannot be compared.
- A mu-plugin that hands the work to another file. A file in its own subfolder is judged as
  unknown code, so a program started there is amber, not red. A file with no PHP extension,
  loaded through a variable, is not read as code at all. The mu-plugin is listed either way.
- A zip behind a compressed media file that unpacks to more than 64 MB. It lands under "Not
  checked".
- What lies behind a single empty block of a tar. busybox tar unpacks it, the scanner names it
  red and does not read it. A .tar.gz inside the copy that unpacks to more than 64 MB is checked
  only up to there, and a .gz there that holds neither a tar nor a database dump is not opened.
- A tar outside the one form it vouches for. It is red, and its list may miss files that a tar
  program writes. Honest archives land there too: sparse files stored as sparse, GNU incremental
  dumps and volume labels, and a file of 8 GiB or more, whose size needs a field
  the form leaves out (GNU's base-256, or a pax size that busybox ignores). When the first place
  outside the form is a sparse file, the finding says so; the sparse file itself is under "Not
  checked", and the files after it are listed and checked as usual. Unpack such an archive,
  pack it again as a zip and scan that. Packing it with `tar -czf` is not enough when that tar is
  bsdtar (the `tar.exe` of Windows), which by default stores a file's holes as sparse wherever the
  file system reports them. A file with holes that the file system does not report goes in whole,
  and the archive stays in the form.

A zip built on purpose to fool how names and folders are read (a decoy core named so that only
Windows unpacks it into place, folders that differ only in letter case, entries no unpacker
writes as a usable file) can take a file off the list of code WordPress loads by itself. These
cases and a few unusual site layouts make up the rest of the list, in
[docs/rules.md](docs/rules.md#what-it-does-not-catch-the-full-list).

## After the scan: test the restore

The scanner reads the copy and runs none of it, so what the code does once it runs only shows
when you run it. A payload can wait on a path nobody visits, and a home page that loads after the
restore proves little. Do this only with a copy that has no red finding. A red one you do not run
at all.

Restore it on a computer or virtual machine you can wipe afterward, and block its outgoing
connections there. The copy carries the site's real settings: with the network open, its contact
form mails real people, a shop's checkout reaches the live payment gateway, and a payload can
call home. A connection the firewall blocked is worth reading in its log. Then walk the paths
the site really uses:

1. Right after the import, dump the whole database one row per line, and note the time:
   `mysqldump --skip-extended-insert --skip-dump-date <database> > before.sql`
   (on MariaDB the program is `mariadb-dump`, with the same options).
2. Log in to wp-admin and open the screens you normally work in.
3. Send every form the site has once, the contact form and, in a shop, the checkout.
4. Click through the front end with the browser's network panel open. That fires the
   `admin-ajax.php` and REST calls your theme and plugins make.
5. Dump the database again to `after.sql` and compare the two files. Transients and sessions
   change on their own; read every other row that appeared or changed, in `wp_users`,
   `wp_usermeta`, `wp_options` and `wp_posts` first (the prefix may be other than `wp_`).
   Read the `cron` row of `wp_options` even when the change looks routine: WordPress keeps its
   scheduled events there, and a hook that was not in it before the walk can fire later, after
   anything you compare today. `wp cron event list --fields=hook,next_run_gmt` before and after
   prints them readably; it loads the site's code, mu-plugins included, so run it only on that
   machine.
6. List the files of the site changed since the time you noted, by their change time, which
   `touch` cannot set back: `find <site folder> -type f -newerct '<time>'`. A file deleted in the
   meantime does not show here.

After these steps, "it restored fine" means that on the paths you walked nothing changed in the
database or the files that you cannot explain. That is narrower than "clean", and the scan cannot
say it for you, because it never runs the code.

## Check the page against this code

`verify_live.py` downloads every file of `scanner/` from a site and compares it byte for byte
with your checkout, then compares the page's security policy and the policy on the scanner's
own files with `_headers`. At helban.dev the page also loads two small scripts of the site (one
remembers in the tab where a visitor came from, one opens the mobile menu); the script lists
them with their hashes so that you can read them.

    python3 verify_live.py

## Run it

    python3 tests/serve.py

and open the address it prints. `serve.py` applies the response headers from `_headers`, the
same file Cloudflare Pages reads. `index.html` is the bare page the tests use. A page that
carries the scanner needs the elements marked `data-scanner="..."` in it and nothing else.
There is no build step: the files in `scanner/` are the files the browser runs.

## Tests

    python3 -m venv tests/.venv
    tests/.venv/bin/pip install -r tests/requirements.txt
    tests/.venv/bin/playwright install chromium firefox
    tests/.venv/bin/python -m pytest tests
    tests/.venv/bin/python tests/run_mutations.py

The tests drive the real page in a real browser. `tests/samples.py` builds every sample
archive from inert bytes: a "program" is the letters MZ and zeros. No real malware is used
anywhere. Each sample lists the exact findings it must produce. `run_mutations.py` then
switches off one check at a time in a copy of the scanner and expects the matching test to
fail, which is the proof that the test guards that check. Before the first mutation it runs
every one of those tests on the untouched scanner and stops if any fails there: a test that
fails anyway would make every mutation it guards look caught.

`SCANNER_BROWSER=firefox` or `webkit` runs the same suite there. Measured on 2026-12-05 with
Chromium 151, Firefox 153 and WebKit 26.5: 964 tests pass in all three (the one live test is
off by default), and 1,130 of 1,130 mutations are caught. The same suite can be pointed at a site
that carries the scanner, with that site's own header rules (`SCANNER_SITE_ROOT`,
`SCANNER_PAGE_PATH` and `SCANNER_SERVED`, described in `tests/serve.py`); the pages at
helban.dev are tested that way before a release. The tests never reach wordpress.org or
wpvulnerability.net; `tests/wporg.py` answers in their place, the way the real hosts answer.
One test does go out, and only when asked: `SCANNER_LIVE=1` checks that an old Elementor
release and WordPress 6.8 really come back with known vulnerabilities.

A 2 GB copy with 58,478 files took about 26 seconds in Chromium with the comparison on
([measurements](docs/rules.md#speed)).

## Third-party code

One file is not ours: `scanner/spark-md5.js` is spark-md5 3.0.2 (WTFPL or MIT), because
wordpress.org publishes core checksums in MD5 only and browsers do not compute MD5. It is the
file from https://registry.npmjs.org/spark-md5/-/spark-md5-3.0.2.tgz, unchanged, SHA-256
`87f7f7804f9e5d55782065d799d75fc8d3b324100b198d1a415632255552736d`. Plugin files are compared
by SHA-256 through the browser's own Web Crypto.

## License

GPL-3.0-or-later. See `LICENSE`.
