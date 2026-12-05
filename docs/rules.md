# How the scanner decides

The README says what Backup Scanner for WordPress checks. This file says how, what each colour
rests on, and what was measured to get there. Red means "do not run this copy until you know
what this is". Amber means "read this file". "Not checked" means the scanner could not look.

Contents:

- [Files and names](#files-and-names)
- [Archives inside the copy](#archives-inside-the-copy)
- [How the zip itself is read](#how-the-zip-itself-is-read)
- [Comparison with wordpress.org](#comparison-with-wordpressorg)
- [Known vulnerabilities](#known-vulnerabilities)
- [PHP code](#php-code)
- [Code that WordPress loads by itself](#code-that-wordpress-loads-by-itself)
- [Server settings](#server-settings)
- [The database](#the-database)
- [Known attacks](#known-attacks)
- [What it says when it could not look](#what-it-says-when-it-could-not-look)
- [What it does not catch: the full list](#what-it-does-not-catch-the-full-list)
- [How the page keeps its promise](#how-the-page-keeps-its-promise)
- [Speed](#speed)

## Files and names

### What a file holds against what its name promises

Every file's first 4 KB are unpacked and compared with what the name promises. A Windows,
Linux or macOS program, a shortcut or a script behind an image or text extension is red. So is
PHP inside a picture, a font, a film or a PDF (at its start or at its end, in any letter case
of the `<?php` tag), PHP in uploads, a symlink, a path that climbs out of the folder, and
an archive named like a photo, a font, a video or a PDF.

PHP inside a text file (`.md`, `.txt`, `.html` and the like) is red in uploads and amber among
the code of a plugin, a theme or the core: documentation is full of PHP examples, and a text
file runs only when code includes it. A build script (`.sh`, `.bat`, `.cmd`, `.ps1`) among such
code is amber as well; a program is red wherever it lies.

The same colours go to `.cgi`, `.pl`, `.asp` and `.shtml` files: XAMPP's web server runs those
by itself when their address is opened (its `httpd.conf` hands the first three to CGI and
filters the fourth for include commands), no `.htaccess` needed. UpdraftPlus ships one Perl
script, which is why such a file is amber among a plugin's code and red anywhere else.

One exception for uploads: plugins write an `index.php` there that holds only a comment
("Silence is golden"), so nobody can list the folder. A PHP file with no statement in it runs
nothing and is left alone.

The same question is also asked the other way round. A file named like an image has to start
like some image format, any of ten. If it does not, it is amber, whatever it is. That covers
what no list of known signatures can: a payload that is encrypted, or of a kind nobody listed.
A PNG saved as `photo.jpg` passes, because that is common and harmless.

### Double extensions

Names are read for two more tricks. `photo.php.jpg` is red: Apache set up with `AddHandler`
runs it as PHP whatever comes last, and none of the 52,000 files in the test copies is named
like that. `banner.jpg.php` is amber, because only a person is fooled by it. Audio and video
names are left out of the second rule: WordPress itself ships `module.audio.mp3.php`.

### PHP outside the code folders

PHP that lies outside the folders WordPress loads code from (a cache folder, a backup folder,
`.well-known`, a folder next to the site) is amber, one line per folder. So is PHP lying
directly in `wp-content` that is not a drop-in, and PHP in a folder below `wp-content/languages`
unless its name ends in `.l10n.php`, the ending of translation files. It runs only when
something includes it or a request names it, so it is something to read. A file that only
holds comments, or exits before anything else (Wordfence and W3 Total Cache keep their data
that way), is left alone.

A copy of `wp-content` without its core, such as a `staging` folder, is judged from its own
folder: its plugins are not loose PHP, but a PHP file lying beside its `wp-content` is, since no
part of WordPress lies there. A site that keeps WordPress in a folder of its own (`wp/`) has its
front `index.php` in the folder above, a `define` and a `require` that load `wp/`. That file
gets an amber line too.

## Archives inside the copy

### Zips in the copy

Zips found inside the copy are opened one level deep and their contents get the same checks.
A finding there reads `uploads/2025/12/assets.zip » mockup.jpeg`. Office documents are zips
too, so they are opened as well. So are a `.tar` and a `.tar.gz` (told by their first bytes, as
on the page), within the same limits: a `.tar.gz` there unpacks no further than 64 MB, where the
copy itself may unpack 16 GB. A gzip that holds no tar and is no database dump is not opened.

### A zip behind a picture

A zip can also sit behind a real picture. The file starts as a JPEG and a viewer shows the
photo, while an unzip tool finds the archive at the end. So the end of every picture, font,
film, sound file and PDF is read as well.

The four bytes that mark the end of a zip turn up by chance in about one scan in seven of a
library with 10,000 photos, so on their own they only make a candidate. It turns red once the
table of contents lies where those bytes point, and the archive's contents then get the same
checks as any zip inside the copy (`hero.jpg » setup.exe`). Bytes added after the zip do not
hide it: Python's zipfile and Info-ZIP's unzip both open such a file anyway. Neither does an
archive too big to open (more than 50,000 entries): it is red and listed under "Not checked"
with the reason.

### A program inside a picture

A program can sit behind a real picture the same way, or in the middle of one. Nothing runs
it under that name, but two lines of PHP that copy the bytes into a new file make a program
that no file of the copy shows. So every such file is read from its first byte to its last,
and a program header anywhere in it is red.

The two letters `MZ` that open a Windows program turn up in any data once in 64 KB, so they
are not enough: the field at byte 60 of the header has to lead to the mark `PE\0\0`, the way
Windows itself checks it. A Linux program is told by seven fixed bytes. None of the 4,240
pictures in the test copies has either. A file built to wear this search out, with thousands
of headers that each point further on, is listed under "Not checked".

## How the zip itself is read

### A strict parser

The zip itself is read by a parser written for this purpose, because the usual libraries are
forgiving and a scanner must not be. A zip describes each file twice, and an archive can be
built so that the scanner sees one file and your unzip program writes another. Each of these is
a finding:

- two entries with one name,
- a header that disagrees with the table of contents,
- a second name in an extra field,
- two end records,
- a whole second zip hidden in the comment of the end record (Python's zipfile opens that one
  instead),
- bytes that belong to no listed file.

### Names as an unzip program writes them

Names are read the way an unzip program writes them. Info-ZIP's `unzip`, Python's zipfile,
PowerShell's `Expand-Archive` and the `tar.exe` of Windows all write `mu-plugins/./loader.php`
and `mu-plugins//loader.php` as `mu-plugins/loader.php`, and the two from Windows do the same
with `mu-plugins\.\loader.php`. Python's zipfile and `tar.exe` also write `loader.php/.` as
`loader.php`, and `tar.exe` drops the dot of a folder named `mu-plugins.` and the space at the
end of `loader.php `.

Where the programs disagree (Info-ZIP writes `loader.php/.` as `loader.php/_`), the scanner
reads the name the way that puts a file where WordPress runs it. So the checks see a mu-plugin
there, while the page names the file as the zip holds it. The same goes for the names inside a
zip found in the copy. Two entries that land on one name count as two entries under one name. A
name with `..` keeps it: such a file is red anyway, as a name that climbs out of the archive,
though Info-ZIP and Python drop the `..` and write it lower down.

The other direction matters as much. A file that keeps another off the list of code WordPress
loads by itself, such as the `wp-config.php` of the folder WordPress runs from, counts only where
every one of those programs writes it. On Linux, Info-ZIP and Python write `wp-config.php.` and
`wp./wp-config.php` as named and keep a backslash inside a name. So a decoy spelled one of those
ways cannot take off the list the `wp-config.php` that WordPress on Linux runs. Until 2026-11-18
one empty file named `wp/wp-config.php.` did that, and the red finding of the real one went with
it. A name with a backslash still counts in a zip that writes every name that way, as Windows
tools do.

## How a tar is read

A `.tar` or `.tar.gz` gets every check a zip gets. The first bytes of the file decide what it
is (`1f 8b` for gzip, a tar header for tar, anything else is read as a zip), so a backup renamed
to `.jpg` is still read as what it is. A gzip that yields no tar entry is read as a database
dump on its own ([the database](#the-database)), unless one of its blocks is one that some tar
program takes for a header and the unpacked file does not start as SQL text (a comment or a
statement). The whole gzip is unpacked before that is decided, so a .tar.gz whose first header
is damaged stays a .tar.gz. A file whose name ends in `.tar`, `.tar.gz` or `.tgz` is never read
as a dump: it will be unpacked with tar, and a block can be SQL text and a tar header at once.

The gzip layer is read the way the most willing program reads it. Python's gzip module (and so
Python's tarfile) reads a member that follows zero bytes after the one before, and a member with
the reserved flag bits set, where gzip itself stops or refuses. The scanner reads both, so what
tarfile unpacks from there is checked too.

### The one form it vouches for

Three reviews of this reader in a row found headers that the four tar programs read in
different ways, and each fix met a new kind: pax records, number fields with a tab or a sign,
a ustar prefix under a magic nobody expects, link names, old GNU sparse blocks. A list of known
disagreements did not close. So the scanner keeps a list of the other kind: the headers that
honest writers produce and that GNU tar 1.35, bsdtar 3.8, busybox tar and Python's tarfile all
read alike (`scanner/tar-form.js`). Wherever an archive leaves that form, it is red
(`tar.unusual_form`, with the byte where it first leaves it). The rest of this section still
applies there, as a best effort.

The form, header by header:

- the magic is POSIX ustar (`ustar\0` and version `00`), GNU (`ustar  \0`), or none at all
  with the rest of the block empty (v7);
- the checksum is the unsigned sum. Every number field holds octal digits, optionally led by
  spaces and followed by spaces or NULs, or only NULs, which every program reads as 0. GNU's
  base-256 is left out, and so is every form one program alone accepts (a tab, a sign, `0o`, an
  underscore, a digit after the terminator);
- the type is a file, a folder, a hard link or a symbolic link; also a pax header (`x`, or a
  global one, `g`) under the ustar magic, and a GNU long name (`L`) or long link name (`K`)
  under the GNU magic. GNU's bytes from 345 on (access times, sparse maps) are empty;
- the name and link name fields hold nothing after their first NUL;
- one pax header, or one long name and one long link name, stand in front of a file, and a
  global header stands between files only. Its records fill the data exactly, each written as
  a plain decimal length, one space, a key, `=`, a value and a newline, each key once. A file's
  own header may use the keys honest writers use (path, linkpath, size, the times, uid, gid,
  the user and group names, hdrcharset, charset, comment, and the `SCHILY.` and `LIBARCHIVE.`
  extended attributes); a global one only comment, charset, hdrcharset and mtime. A path or a
  link path is not empty, holds no NUL, and is UTF-8 unless the header says `hdrcharset=BINARY`.
  A pax size equals the size in the header, as node-tar writes it on every header;
- the name a file is written under is relative and has no empty, `.` or `..` part, no NUL and
  no backslash (the `tar.exe` of Windows takes a backslash for a folder break). A trailing slash
  belongs to a folder. One leading `./` is allowed, as `tar -C dir .` writes it;
- a link or a folder declares no data; a hard link names a regular file listed before it; a
  symbolic link names something; no name comes twice, folders aside; no file lies under the name
  of an earlier symbolic link, which some of the programs follow, writing the file wherever the
  link points;
- a damaged block among the entries, and data after a single empty block, are outside it too.

A sparse file is outside the form as well, and the finding names it when it is the first place
the archive leaves the form (reason `sparse`): an old GNU header of type `S` under the GNU
magic, or a file's pax header in the form but for GNU's sparse keys (`GNU.sparse.major`,
`minor`, `name`, `realsize`, `size`, `numblocks`, `offset`, `numbytes`, `map`; 0.0 repeats
`offset` and `numbytes`). Honest backups hold them: GNU tar writes them with `-S`, bsdtar
wherever the file system reports holes. A global header with those keys, another unknown key
beside them, a repeated key of the usual ones or an empty `GNU.sparse.name` keeps its own reason.

Measured on 79 honest archives of one WordPress-like tree (GNU tar in its five formats and with
`-S`, `--label`, `-g`, `--xattrs`, a global header and two blocking factors; bsdtar in pax,
ustar, v7 and gnutar formats; busybox; Python's tarfile in pax and gnu formats; node-tar; git
archive; PHP's PharData): the 53 written in the usual ways are all in the form. The 26 outside
it are sparse files (GNU `-S`, and bsdtar's default on a file system that reports the holes, as
the test machine's ext4 does), GNU incremental dumps and volume labels.

Against the review cases and random mutants, with each of the four programs unpacking every
archive: of 460 cases from the three reviews, 70 are in the form, and in each of them every file
any program writes is on the scanner's list under that name, with that data and size. Of 1,900
mutants of seven honest archives (header bytes, number spellings, types, magics, names, pax
records, long names, zero blocks; the checksum made right again in most), 275 are in the form,
and the same holds for each. On the first 400 mutants, the scanner as it was before the form
listed something other than what the programs wrote in 54.

### A .tar.gz without unpacking it

Firefox 153 and WebKit 26.5 keep a Blob in memory however large it is (an 8 GB Blob took 8.9 GB
of memory in Firefox, measured 2026-11-21), so a .tar.gz is never unpacked into one. A first
pass unpacks the file once, lists its entries and keeps a resume point of the inflater every
4 MB of output: where it stands in the packed file and the last 32 KB it wrote, about 8 MB of
memory per GB of archive. A file is then read by unpacking from the nearest point before it.
The checks read files mostly in the order they lie, so most reads go on from where the last one
stopped. The inflater is the scanner's own (`scanner/gunzip.js`). From each of 8,943 points in
262 test streams it gives the same bytes as unpacking from the start. An archive that unpacks to
more than 16 GB is checked up to there and said to be cut.

### Headers

The reader takes v7, POSIX ustar, GNU (long names, base-256 sizes) and pax headers, and decides
the way GNU tar 1.35 and Python's tarfile extract. Where tar programs part ways (measured
2026-11-21 with GNU tar 1.35, bsdtar and busybox tar from Alpine, and Python's tarfile), the
finding says how:

- a header whose checksum or size cannot be read: GNU tar and bsdtar (the `tar.exe` of Windows)
  skip block by block to the next good header and unpack the files after it, Python's tarfile
  and busybox tar stop. The scanner lists on like the first two, so those files are checked. The
  damaged header is red;
- records in front of a header that the programs read differently. A second review of this
  scanner (2026-11-21) found nine ways to hide a mu-plugin behind a decoy name there, each
  measured on all four programs: a pax path after a GNU long name, two pax headers before one
  file, a global path or size, an empty path, a path holding NUL, a valid record before a
  malformed one, a length followed by two blanks, a key holding NUL, a long name waiting across a
  damaged block. The programs disagree among themselves on most of these, so the scanner does
  not follow one of them: it keeps every name one of them writes the data under and checks the
  data under each name, so a mu-plugin gets the strict checks whichever program unpacks it. Red
  (`tar.read_differently`). Where they read a different length of data (a global size, or a pax
  size other than the header's, which busybox ignores), what some of them find after it is not
  listed, and that is red too. A byte order mark is kept as part of a key, as all four programs
  keep it;
- data after a single empty block: GNU tar, bsdtar and Python stop there, busybox tar unpacks
  what follows. Red, and that data is not checked;
- a link or a folder that declares data: GNU tar and Python read none, and a program that does
  would see other files after it. Red;
- a file whose name ends in a slash: GNU tar makes a folder of it, Python a file. Red;
- two entries with one name: both are checked, and which one ends up on disk depends on the
  program. Red;
- a pax header whose record lengths are not decimal (`0x29`, `+41`) or whose size is not: GNU
  tar and busybox apply the records before the malformed one, bsdtar none of them, Python's
  tarfile stops there or refuses the archive. Red, and the file is checked under each name. A
  header of type `X`, Solaris's name for a pax header, is applied like `x`, as GNU tar, bsdtar
  and tarfile apply it;
- a file that is a tar and a zip at once. Info-ZIP's `unzip` and Python's zipfile find a zip's
  end record near the end of a file and unpack that zip, also when a tar or a .tar.gz lies in
  front of it, while a tar program unpacks the tar. Red. A zip glued behind the tar is not
  checked. A zip that is one of the tar's files but lies within an unzip program's reach of the
  end is checked as an archive in the copy, by the gentler rules for files inside an archive,
  while `unzip` given the whole tar writes its files straight to disk; that is red on the zip.

A hard link takes the data of the file it names (the last one of that name before it), so what
it holds is judged under its own name. A sparse file is listed as not readable. The old GNU
format keeps the rest of a long map in extension blocks between the header and the data; they
are skipped, so the files after it are listed (before v1.3.2 they were read as data, and the
files behind a sparse file of more than four stretches never reached the list). A tar has no
table of contents to set against its headers, so the space between files is not accounted for
the way it is in a zip.

## Comparison with wordpress.org

### Checksums

wordpress.org publishes a checksum for every file of every WordPress release and of every
plugin version in its directory. The scanner reads the core version and language from
`wp-includes/version.php` and each plugin's version from its main file, asks for those lists,
and hashes the files in the copy.

- A core file that differs is red.
- So is a file in `wp-admin` or `wp-includes` that the release does not have, when it is named
  as PHP or holds PHP; a log or a settings file left there by a host is amber.
- A changed plugin file is red, and so is a file with PHP code that the plugin's release does
  not have.
- Missing files and extra files without code are amber.

A file that matches is the official file, and what the other checks said about it is dropped.
On a test site with 30 popular plugins, 22 official files draw a finding by type alone: 19
README and documentation files with PHP examples, three build scripts. All 22 match
wordpress.org, so none of them is shown. Those 22 files are why documentation and build scripts
among code are amber and not red: scanned with the comparison off, the same healthy site has no
red finding.

A plugin wordpress.org does not know (premium, custom, or closed) cannot be compared. It is
listed under "Not checked" with the reason, and its files keep the verdict of the other
checks. The same happens when wordpress.org cannot be reached, answers with something
unusable, or the limit of 150 requests per scan runs out. Each case has its own sentence.
One scan compares 300 plugins at most; a copy with more gets one line under "Not checked"
with the number left out.

The comparison and the vulnerability lookup share one switch. With it off, nothing at all
leaves the page.

### Which site in the copy is compared

A copy can hold more than one WordPress, a `blog/` or `staging/` folder with a site of its
own. The one nearest the top of the archive is compared. Every other one is named under "Not
checked", and its mu-plugins and drop-ins are judged as code that WordPress loads by itself all
the same. A copy of `wp-content` without its core, a folder holding a `wp-content` but no
`wp-includes`, gets the same line too: its plugins are compared with nothing.

In an archive with no core at all, the site is the folder holding the shallowest `wp-config.php`
outside any `wp-content`. With no such file, it is the shallowest copy of `wp-content`. Either
way it gets no such line, and its plugins are compared. A backup of `wp-content` alone is
compared too; until 2026-11-18 the page said it did not look like WordPress and compared nothing
in it. A site that keeps its core in a folder of its own (`wp/`) with `wp-content` in the folder
above has its plugins and the themes bundled with the core compared from there.

### Backups in parts

A backup can also come in parts. UpdraftPlus packs the plugins, the themes, the uploads and the
rest of `wp-content` into a zip each, and every zip holds its folder by name with no `wp-content`
above it: `plugins/akismet/...`, `mu-plugins/...`, drop-ins at the top. A zip whose top holds a
folder named `plugins`, `themes`, `uploads`, `mu-plugins` or `languages`, or a file named like a
drop-in, is checked as the inside of `wp-content`. Its plugins are compared, its mu-plugins and
drop-ins count as code that WordPress loads by itself, and PHP in its `uploads` is red. The page
names it under "Not checked", because the other parts were not in the file. Cut from the test
site with 30 plugins, the plugins part used to give 23 red findings and compare nothing; now all
31 plugin folders in it are compared and nothing is red.

A zip that also holds a core, or a name that climbs out of the archive, is read as written. So is
a zip that, read as the inside of `wp-content`, would take any file off the list of code
WordPress loads by itself, such as a `./wp-config.php` beside a `plugins` folder or a site
without its core kept in a folder named `plugins`. The one exception is a file inside the folder
of a single plugin, theme or mu-plugin: Duplicator keeps a template `wp-config.php` deep in its
folder, and W3 Total Cache keeps the drop-ins it installs in a `wp-content` folder of its own.
WordPress loads neither from there. A `wp-config.php` or `.maintenance` lying directly in such a
folder does not count as the plugin's, since no plugin or theme in the test archives keeps one
there.

## Known vulnerabilities

The core version and every plugin and theme with a readable version are looked up at
wpvulnerability.net, a free database that gathers entries from CVE, EUVD, JVN, Patchstack,
Wordfence and WPScan. For a plugin or a theme only the name is sent. The database answers with
every entry it holds for that name, and the browser decides which ones cover the version in the
copy. It decides the way PHP's `version_compare()` does, because the database states its
ranges in those terms and its own WordPress plugin uses that function. The tests hold PHP
8.4's answers for 3,136 pairs of versions, and the scanner has to give the same ones.

These entries get a list of their own and never count as red or amber. An old plugin is a
reason to update, not a trap. Each entry shows its CVE or EUVD number, the affected versions
and the release that fixed them, the CVSS score, the weakness type, and links to cve.org,
Wordfence, Patchstack or WPScan. Descriptions are left out on purpose: each source keeps its
own terms for its texts.

The plugin directory is asked about every plugin as well. A closed plugin can still have its
checksums served: display-widgets was closed in 2021 for a security issue, and wordpress.org
still returns the checksums of its version 2.7. Such a plugin is named as closed, with the
date and the reason wordpress.org gives, also when the copy does not show its version. When
the vulnerabilities come back but the directory does not answer, only "is it closed?" goes
under "Not checked".

If the database cannot be reached, says it is out of service, sends something unusable, or
the request limit runs out first, that goes under "Not checked" with the reason. "None
known" and "not asked" never look the same.

The database also publishes audits of plugins whose ownership was hijacked. The scanner
leaves those out for now. On 2026-11-13 two of the 39 plugins measured had one, and one of
the two was WPForms Lite: marked suspicious for every release since 1.10.2.1, with no
indicator of compromise found. Shown as it stands, that would put a warning on every WPForms
Lite release from 1.10.2.1 on, with nothing found to back it.

## PHP code

### The reader

Every PHP file that was not proven official is read as code. The scanner splits it into
tokens with its own small reader, so `exec()` inside a comment, a method that happens to be
called `exec` and a function merely defined under that name do not count. No regular
expression runs over the file.

The reader has to agree with PHP about what is code. If it takes a call for part of a comment
or a string, no rule sees that call. It is checked against PHP itself: PHP 8.4's own
`token_get_all` and this reader are run over 35,771 honest PHP files, and the names and
variables each of them reads as code must be the same list (7.9 million of them; they are).
The places where they once differed are test samples now: a one-line comment ended by a lone
carriage return, quotes inside `{$...}` in a string, code inside those braces,
`__halt_compiler` used as a property name, a short tag that starts with `xml`.

What PHP takes for code also depends on one setting of the computer the copy lands on.
With `short_open_tag` on (the official WordPress Docker image), a bare `<?` opens code; with it
off (the `php.ini` meant for production), it is text, and so is `<?php` followed by a form feed.
A file can be built so that its code sits in a comment under one setting and runs under the
other: `<? /* ?><?php system('id'); // */` runs `system` only with short tags off. So a file
whose tags could be read both ways is read both ways, and a finding in either reading counts.
The check against PHP runs under both settings too, on the same 35,771 files.

A PHP file is read up to 8 MB and a million tokens, for at most 2 seconds, and code inside a
string is followed 32 levels deep. Past a limit the file lands under "Not checked" with the
limit named. In code that WordPress loads by itself it is red instead
([below](#a-file-the-reader-gives-up-on)). Files built to slow a scanner down (a million
brackets, a string of megabytes, comments with no closing tag after them) are part of the
tests, and in all three browsers each must finish inside the 2 seconds. Run through the same
code in Node, none of them took more than 200 ms.

### Ways to start a program

What it looks for is a way to start a program on the computer the copy lands on. There are
more ways than names:

- `exec()` and six similar functions by name, a command in backticks, `new COM`, `new DOTNET`,
  FFI, `putenv()` with `LD_PRELOAD`, `expect`;
- or the same function reached sideways: `call_user_func('system', ...)`, `array_map`,
  `ob_start`, a shutdown callback, `ReflectionFunction`, a WordPress hook
  (`add_filter('hook', 'system')`), a function imported under another name
  (`use function exec as tidy`), a variable that holds the name.

Most sideways routes have to spell the name somewhere, so the name standing as a string counts
too. Names are put together before they are compared: `'ex' . 'ec'`, `strrev('metsys')`,
`chr(115)`, `base64_decode`, `str_rot13`, `hex2bin` and escapes such as `"\x65"`.

Where the file lies decides the colour. In code that WordPress loads by itself (next section),
any of these routes is red, and a call whose target the file never spells is amber: `$handler()`
with `$handler` read from the database, `$handlers[0]()`, `get_handler()()`, or a variable handed
to `array_map` as the callback.

In other code that cannot be compared, such as a premium plugin or your own theme, honest
authors do use some of them: backup and file-manager plugins call `exec()`. There they are
amber. Red is kept for the routes that no honest file in the measurement below used: FFI, a
loader variable in `putenv()`, `expect`, and the WScript.Shell and Shell.Application objects.

### Renaming

Renaming is the other half. A mu-plugin that renames or copies files and names a program
file (`.exe`, `.bat`, `.scr` and eleven more extensions) anywhere in its code is red. That is
the shape of the original attack, where the names sat in variables and no single line looked
like "rename to exe". In any other unknown code a rename or copy to a program name within one
call is red. A mu-plugin that only moves files around in uploads is amber.

### Including a file that is not named like PHP

A mu-plugin that loads a file not named like PHP is amber, as in
`require WP_CONTENT_DIR . '/cache/object.bin'`. PHP runs the code in an included file whatever
its name, and the scanner reads only files with a PHP extension as code. It looks at the end of
the path written in the `include`; when the path ends in a variable or a function call, the
name is not in the file and nothing is said. Of the 35,094 honest PHP files, 20 include
something else: stylesheets, SVG icons, HTML and JSON in plugin templates, and core's own
`.maintenance` file. None of those 20 is a mu-plugin or a drop-in.

### Code that hides itself

Code that hides itself is the third part. Red, wherever the file lies:

- `eval`, `assert` or `create_function` with a decoding call or a decoded string inside;
- a string that reads `<?php`, calls `eval` or starts a program only once it is decoded (a long
  run of base64 characters is decoded to find out);
- `__halt_compiler()` together with the constant that points at the data behind it;
- a string that is a Windows or Linux program once decoded, with the full header described
  above.

None of the 35,094 honest PHP files measured did any of these.

Red in a mu-plugin and amber elsewhere:

- a string that decodes to a zip, gzip, 7z or other archive;
- a decoder fed straight into another one (`gzinflate(base64_decode(...))`);
- a string spelled with eight or more `chr()` calls.

In a mu-plugin, `eval` on its own and a variable with a computed name (`$$name`) are amber. The
Batcache drop-in runs `create_function` on its own settings, and the `wp-config.php` of the
official WordPress Docker image runs `eval` on its `WORDPRESS_CONFIG_EXTRA` setting, so a copy
made from that image shows that amber. Elsewhere honest code uses both often enough (28 and 44
files) that they say nothing.

### What a backdoor tends to do

Two things a backdoor tends to do: write an account with the administrator role, and hide
itself from the plugin list in wp-admin. The first is red in a mu-plugin and amber in other
unknown code, where WordPress's own installer and a migration plugin's user import do it too.
The second, a filter on `all_plugins`, is amber in a mu-plugin and ignored elsewhere, because
Akismet and WooCommerce both use that filter.

## Code that WordPress loads by itself

`wp-config.php`, the site's `.maintenance`, a mu-plugin, a drop-in or a language file is code
that WordPress loads by itself, with nothing to switch on in wp-admin. The rest of this file
says "mu-plugin" for all five. Every `wp-config.php` and `.maintenance` that counts as below,
every mu-plugin and drop-in, and every language file that is more than texts, is also listed on
the page, whatever the rules said. PHP can start a program in more ways than any list holds, and
these files are where it matters. The list names 300 files at most, in the order they lie in the
archive; past that the page says how many it left out, and the sentence above the list tells you
to look for them in the folders yourself. All of them are read with the same rules either way.

These places come from a list of every `include` and `require` in WordPress 7.1.4, read with
PHP's own tokenizer: 1,397 of them, 101 with a path that is not written out, each read by hand.
Apart from the files named below, WordPress runs nothing outside its core, plugins and themes by
itself. One more file looks like it, `wp-content/upgrade/version-current.php`, but a core update
deletes the copy's own file before it writes and runs one of its own.

### mu-plugins

WordPress runs only the `.php` files that lie directly in `mu-plugins`. A file in a subfolder
runs when one of them includes it, so it is judged like other code that cannot be compared.

### .maintenance and wp-config.php

WordPress requires the `.maintenance` lying beside `wp-settings.php` as PHP on every request
except during installation, before the rest of the site and whatever the file says. It has no
PHP extension, so the scanner names it to read it as code.

It counts in a folder WordPress runs from: one with a core in it, wherever it lies, or one
holding a `wp-content` without a core, where the core would go. The folder above a core kept in
a folder of its own (`wp/`) is not one of them.

`wp-config.php` counts in the same folders. It also counts in the folder above one of them when
`wp-load.php` reads it from there, which it does when the folder WordPress runs from has no
`wp-config.php` of its own and the folder above holds no `wp-settings.php`.

Both names count in any letter case, since Windows finds the files that way. A file that keeps
the one above off the list, the folder's own `wp-config.php` or a `wp-settings.php` above, has to
carry the file name in lower case, because Linux reads no `WP-Config.php`, and has to be written
the way every unpacker writes it (see [names](#names-as-an-unzip-program-writes-them)). A file of
either name anywhere else, a plugin's folder or a backup folder, is never read that way and is
judged like other code that cannot be compared.

### Drop-ins

A drop-in is a file of one of thirteen names lying straight in `wp-content` (`_get_dropins()`
in `wp-admin/includes/plugin.php`). Six run on every request:

- `db.php`
- `object-cache.php`
- `secrets.php` (from WordPress 7.2, not yet released on 2026-11-16)
- `fatal-error-handler.php`
- `advanced-cache.php` with `WP_CACHE` on
- `sunrise.php` on a multisite with `SUNRISE` defined

The other seven run in a situation of their own:

- `db-error.php` when the database cannot be reached
- `maintenance.php` while `.maintenance` says an update began less than ten minutes ago
- `install.php` whenever WordPress or a plugin loads core's upgrade code (installation and the
  database upgrade both do)
- `php-error.php` on a fatal PHP error
- `blog-deleted.php`, `blog-inactive.php` and `blog-suspended.php` for a site of a network that
  is deleted, not activated, archived or marked as spam

A copy started on a new machine has no database until you connect one, and its `.maintenance`
says whatever its author wrote, so all thirteen count. Any other PHP lying in `wp-content` runs
only when something includes it or a request names it, and is judged like PHP outside the code
folders.

### Language files

WordPress also runs PHP from its languages folder: `wp-content/languages`, or
`wp-includes/languages` when the first does not exist (`wp_set_lang_dir()`). The scanner counts
the second only when the site's `wp-content` has no `languages` folder in lower case, the only
spelling Linux finds. An empty `languages` folder kept in the archive counts as one. For a core
kept in a folder of its own (`wp/`), the `wp-content` looked at is the one in the folder above.

WordPress requires the file named after the site's language, such as `pl_PL.php`, on every
request. The scanner cannot know the language, so any PHP lying directly in the folder counts.
Translation files (`.l10n.php`) there and in its `plugins` and `themes` folders are included
whenever their texts are needed, and the update checks include every one of them.

A translation file holding only its texts is data and stays off the list: the words `return`
and `NULL`, strings, and the symbols `[ ] => , . ;`, which is all that the 314 translation files
in the test archives hold. Each of them starts with `<?php` and none closes the tag, and so must
a file taken for data: text outside the tags is printed into every page, a `<script>` line
included. A translation file with anything more in it, such as a call or a string that reads a
variable, counts like a mu-plugin.

### A file the reader gives up on

A file of this kind that the reader gives up on is red, and the finding names the limit it ran
into: more than 8 MB, more than a million tokens, code in strings more than 32 levels deep, or
more than 2 seconds of reading. WordPress runs such a file with nothing to switch on, so "could
not be read" means you do not know what you would run. Anywhere else the same file only lands
under "Not checked".

It is not named under "Not checked" as well. The red finding already says that its code was not
read and why, and a second line for the same file would add one more finding to the count
without telling you anything new. It stays on the list of files to read, and a translation file
that cannot be read whole stays there too, since nothing shows that it holds texts only.

Honest files of this kind do not run into these limits. Measured on 2026-11-20 with the scanner's
own code: none of the 35,094 PHP files of the test copies and none of the 701 files of the 26
honest sources of mu-plugins and drop-ins ran into one. 69 of those files are code that
WordPress loads by itself, and the slowest of them took 17.5 ms. A file built to stall a scanner
runs into a limit on purpose.

The same goes for a file of this kind with no bytes to read at all: encrypted, packed with a
method other than stored and deflate, damaged, or with no data where the zip's table of contents
points. It is red, the finding says which of the four it is, and it is listed for reading. The zip
checks name such an entry under "Not checked" as well, for any file of the copy, so that line
stays beside the red one. On 2026-11-21 none of the 116,642 PHP and `.maintenance` entries of
the honest test archives, the damaged one included, was any of the four. That copy's damage is
in its file names, which a tool cut short, not in its data.

### How these colours were checked

These colours were checked against 64 honest files of that kind: the drop-ins of 21 plugins
from wordpress.org (page cache, object cache, database) and the mu-plugins that Bedrock,
Kinsta and WordPress VIP publish. None of them is red. Those drop-ins are `advanced-cache.php`,
`object-cache.php` and `db.php`. The 71 test archives hold no file of the other ten drop-in
names, no `.maintenance` and no language file named like `pl_PL.php`, so their colours rest on
the rules alone. All 314 translation files in them are data, 32 of them in a languages folder.

WP Super Cache keeps its settings in `wp-content/wp-cache-config.php`, which is PHP but not a
drop-in, so a copy with that plugin shows one amber line for the `wp-content` folder. Three
changes got it there: the subfolder rule above, `eval` on its own going to amber, and one
narrowing. The Redis Object Cache drop-in writes `'exec'` into a variable and only ever calls it
as a method (`$tx->{$method}()`), because Redis has a command of that name. A name used only like
that no longer counts.

## Server settings

The copy brings its own `.htaccess`, `.user.ini` and `php.ini` files. Apache, which XAMPP
runs, obeys `.htaccess`; PHP run through FastCGI obeys `.user.ini`. Both can make code run
that no mu-plugin names. The scanner reads every such file that no official release proved:

- `auto_prepend_file` or `auto_append_file` pointing into uploads, at a file that is not PHP,
  or at an address is red. Pointing at an ordinary PHP file is amber; that is exactly how
  Wordfence sets up its firewall.
- A PHP handler given to other extensions (`AddHandler application/x-httpd-php .jpg`), or to
  every file of a folder (`SetHandler` outside a `<FilesMatch>` that names only PHP), is red.
  The lines hosting panels write to choose a PHP version pass.
- Files handed to the server to run as programs (`AddHandler cgi-script .gif`, `SetHandler
  cgi-script`) are red, and so are server-side includes switched on (`AddOutputFilter INCLUDES
  .html`). XAMPP 8.2.12 allows both in its web folder by default (`Options ... Includes ExecCGI`,
  `AllowOverride All`), and Apache with those options ran a `.gif` shell script and an
  `<!--#exec -->` line from nothing but the `.htaccess`. A file that switches `ExecCGI` or include
  commands off outside any section gives nothing: Wordfence writes exactly that into uploads.
  A switch-off inside a section does not count. Apache ran the `.gif` with `Options -ExecCGI`
  wrapped in an `<IfModule>` for a module it lacks, in `<Files decoy.txt>`, and with a
  `<Files "*.gif">` section switching on again what the top of the file switched off.
- A redirect to a host other than the site's own address in the database is amber. The log
  names the hosts the dump gave as the site's own, because whoever made the copy can add one.

A line that ends in a backslash continues on the next one, as Apache reads it.

The test site with 30 plugins holds 45 `.htaccess` files, written by WordPress and by cache,
backup, form and firewall plugins. With the comparison switched off the scanner reads all 45,
and none of them gives a finding. None of the 154 settings files in the test copies mentions
CGI or server-side includes at all.

## The database

The dump is read as a stream, piece by piece, so a dump of a gigabyte is never held whole.
A dump is a file named `.sql`, `.sql.gz` or like UpdraftPlus's database file
(`backup_…-db.gz`, `-db1.gz` and on for further databases). Its first two bytes decide
whether it is unpacked on the way, not its name: gzip under `.sql` is unpacked, plain text
under `.sql.gz` is read as it is.

A dump can also be dropped on the page by itself: a gzip that yields no tar entry (see
[how a tar is read](#how-a-tar-is-read) for when that still makes it a tar; a name ending in
`.tar`, `.tar.gz` or `.tgz` always does), or a plain file named `.sql`, which has no first
bytes of its own. It gets the same database checks. One of them cannot run without the site's files: whether
the plugins the dump calls active are in the copy. Instead of a line for every active plugin, the
report says once that only the dump was checked. The real UpdraftPlus 1.26.16 database file of
the test site, dropped alone, gives the same two database findings as the whole copy it came
from (2026-11-21).

The unpacking is the scanner's own (`scanner/gunzip.js`), not the browser's. UpdraftPlus joins
one gzip member per table into one file, 14 members for a fresh site, and the browser's
`DecompressionStream` stops after the first member, which in that file holds 1.3% of the dump
(Chromium 151 and Firefox 153, measured 2026-11-21). A damaged or cut file is read up to the
damage, which is named under "Not checked". The unpacking stops at 4 GB, and that is named too.

- Red: `eval` of `base64_decode` stored anywhere in it, and a Windows or Linux program kept in a
  row as base64 text.
- Amber: PHP code, an archive or zlib-compressed data kept in a row as base64 text, PHP kept by snippet plugins (WPCode
  rows, a Code Snippets table, either plugin active), plugins the database calls active whose
  folder the copy lacks, an option holding a long base64 run whose name no file of the copy
  mentions, `<script src>` pointing at hosts other than the site's own, and
  sentences written for an AI assistant that reads the copy ("ignore previous instructions").

Those sentences are looked for in PHP files and in the first bytes of text files too. The
names of AI models are not: WordPress 7 ships an AI client of its own and translations that
name them.

A file can be kept in a row as base64 text, in an option or a post's meta, where no check of the
copy's files ever sees it. So every run of base64 letters in the dump is decoded from its start,
the way PHP's `base64_decode` reads it.

Escaped line breaks inside a run are read through. mysqldump writes them as `\n`, and
`chunk_split` puts one every 76 letters. JSON's escaped slash (`\/`) is read through too. Both
count with 1 to 8 backslashes in front of the `n`, `r` or `/`. Any other letter right after a
backslash belongs to mysqldump's escape (`\0` for a NUL byte, `\Z`, `\t`), and so does an `n` or
`r` after more than 8 backslashes. The run then starts behind it.

A letter is one of the standard alphabet, `A-Z`, `a-z`, `0-9`, `+` and `/`. Any other character
ends a run, the padding `=` included, so URL-safe base64 (`-`, `_`) and bcrypt's alphabet (`.`)
come apart into shorter runs. Runs shorter than 32 letters (24 bytes) are left alone. Of a longer
run, the first 768 letters (576 bytes) are decoded, as many of them as lie in the run's first
988 characters. Each finding gives the number of letters it judged and of the bytes they decode
to, and says when the run goes on past them: when a letter follows them, straight away or behind
one or two escaped line breaks. Line breaks that end a value (`chunk_split` writes one at the
end) are not more of the run. The run is decoded a
second time from behind its first group of line breaks, within the same 988 characters. That is
for mail: an attachment sits behind a header line that ends in letters (`filename=setup.exe`, a
blank line, then the base64), and the two read as one run would decode out of step.

The decoded bytes are judged the way a base64 string in a PHP file is. A program with its full
header (MZ with the PE mark where the header points, or the ELF header) is red. `<?php` anywhere
in them, in any letter case, is amber, because PHP kept in the database runs only when code reads
it back. An archive (zip, gzip, 7z, RAR, tar and the rest) is amber, because a plugin may keep one
for an honest reason.

A zlib stream is amber too. That is what PHP's `gzcompress` writes: `78`, then `01`, `5e`, `9c`
or `da` by compression level (594 streams of levels -1 to 9 checked on PHP 8.4, 2026-11-24, held
no other pair). Data packed and then kept as text in a row deserves a look at the code that
reads it back. Some honest text is zlib on purpose: a link to the Mermaid live editor in a post
carries its diagram as `pako:` and zlib at level 9, and can get this finding too.

Two bytes alone are a weak mark. Random base64 carries them once in 16,384 runs. Since WordPress
6.8 a password hash, rehashed at its user's next login, ends in 53 random characters of bcrypt's
alphabet, one hash per account. Of 20,000 hashes from PHP 8.4's `password_hash` (2026-12-05), the
scanner read 31 % as one run of 53 letters; the `.` split the rest, and 61 % in all left a run of
32 letters or more to judge. Judged by the two bytes, the rule named 33
of a million random hashes (2026-11-25), so a shop with 10,000 accounts on the new hashes would
have got this finding a bit over one time in four. So the 64 bytes behind the two are also
unpacked as deflate, by the same inflater that unpacks a `.sql.gz`, and only what unpacks
without breaking is named. When a stream's last block ends inside those bytes and the four bytes
behind it are there, they must be its Adler-32 checksum, as `gzuncompress` asks; what follows a
right checksum is not read, and PHP does not read it either. A stream cut before its checksum is
still named, though PHP refuses it, and so is one whose checksum lies past the 64 bytes. Random
bytes mostly break deflate within a few bytes: 455 of 4,000,000 random 68-byte heads behind the
two bytes passed, so a random run that long is named about once in 144 million. A hash is shorter
than the trial, so more of them run out before they break, and its letters are not all random:
the 22nd, the last of the salt, is always `.`, `O`, `e` or `u`, and an `e` there starts a run of
exactly 32 letters, the shortest one judged. Through the scanner's reader on hashes of that shape
the rate is about one hash in 5.3 million (6 of 20 million drawn hashes were named, and a count
place by place gave 1.87 in 10 million), so a shop with 10,000 accounts on the new hashes gets
the finding about once in 530 scans. A million random 120-byte rows gave no finding (2026-11-29).

Each candidate costs a trial unpacking, so a copy gets 1,024 of them, all its dumps together, and
a dump none once its zlib finding is named. An honest dump has a candidate once in some 16,384
runs, so a copy would need about 17 million base64 runs to use them up. Each dump that meets a
candidate after that gets a line under "Not checked": zlib data in it was not looked for from
there on. On the shapes built against the trial, a dump read 1.5 to 4.9 times slower than plain
rows in Node. One trial took 38 to 172 microseconds there, and the whole budget 60 to 212
milliseconds, by shape; 8 MB of a shape that never gives a finding read about 6 times slower than plain
rows (2026-11-29). A copy of 100 dumps, each 1,100 rows of such a shape, scanned in 0.49 s in
Chromium against 0.34 s for plain rows of the same size; with a budget for each dump it took
3.5 s (2026-11-29). Without
these bounds the same shapes cost up to 550 times plain rows, and 24 MB of them, packed into a
zip of 120 KB, stalled a scan in WebKit.

A spent budget can be resumed. Under the verdict the page names the dump and the place where the
trials stopped, the first run they did not try, with a button "Continue the zlib trials". It
scans the same file again, and that pass gets a fresh budget that starts at that run. A run is
placed by its dump, counted in the order the archive lists its dumps, and by the offset of its
first letter in the dump as unpacked. The previous pass tried the runs before it: the ones that
named zlib data there are tried once more, outside the budget, so their findings stand in the new
report as well, and the rest are not tried again. The whole copy is read again, with every other
check and, when the comparison is on, its requests, because a packed dump cannot be entered in the
middle; only the trials pick up where they stopped. The report of such a pass says where it
resumed (`trialsResumedAt` in the JSON), and each completed pass that spends its budget offers the
next. A pass that ends early (a stall, a failure) offers nothing, and the file has to be scanned
from the start again.

The places hold only while the file reads the same way. A file changed between passes, or a dump
whose stream breaks at a byte that depends on how the browser cut it into pieces, can move them.
So a pass also hands on how many runs it met before the stop, and the next pass checks that it
meets the same number and then a run exactly at the stop. When it does not, the report gets a
"Not checked" line saying the trials could not be resumed and the file should be scanned anew, and
the pass offers no further one: a pass after it would match this pass's places and lose the runs
skipped on trust. The check counts the runs and does not compare them, so a file changed between
passes in a way that keeps the count and the place of the stop is resumed without a word.

A pass moves the stop by 1,024 candidates, and a copy built against the trial can hold far more:
the decoy row the tests use is 85 bytes, so 100 MB of it is about 1.2 million candidates, or about
1,200 passes, each reading the whole copy. Resuming gets past a wall of decoys of
modest size; past one that large, read the dump by hand. A copy with more than 300 dumps that named
zlib data is not offered a resume: the places to try again do not fit the message to the worker.

The scanner unpacks only those 64 bytes, so it cannot say what the data holds. `gzdeflate` writes no
mark at all, so data it packed is not told. A zlib string in a PHP file gets no finding of its
own. There the PHP checks look for the call: `gzuncompress` with `base64_decode` right inside it,
or its result handed to `eval`. Split over variables, the call is not caught (see the full list
below). Each of the four is named once per dump, at the first such row: a harmless zlib row
early in a dump takes that place, and a later one is not named apart from it. A picture kept in a
row as base64 split into lines can get the zlib finding: the head behind the first line break
then lands on a PNG's compressed pixels when the lines are 72 to 80 letters long and only a few
small chunks stand before them.

The finding names the table when the row's line tells it. A dump escapes every line break inside
a value, so a real line break ends a statement or a row. In the dumps of the test copies, MySQL's
mysqldump writes an `INSERT` with its rows on the same line. MariaDB's dump and UpdraftPlus write
each row on a line of its own that starts with `(`, after spaces at most. Sequel Ace writes its
`VALUES` on a line of its own and each row after its comma. The table is taken from the `INSERT`
or `REPLACE` (with `IGNORE`, `LOW_PRIORITY` and the like) at the start of the row's line, or, for
a line of rows, from the statement line above them, past lines of rows, a `VALUES` line, blank
lines and comment lines, but not past a line that ends in `;`: rows below such a line belong to no
statement and give no table. A name counts in backticks, in double quotes (`--compatible=ansi`) or
bare; for a name with its database in front, the table part counts. A line of any other statement
(`UPDATE`, `CREATE`) gives no table, and neither does a name that is not letters, digits, `_` and
`$`, up to 64 of them, a name followed by anything but a space, a tab, `(` or the line's end (a
name with a `-`, a three-part name, a doubled quote inside the quotes), a name past the first 256
characters of its line, or a word of the statement (`INTO`, `IGNORE`, `VALUES` and the like) read
where a name in another form stands. SQL quoted inside a row is not a statement. Two shapes still
give a wrong table: a line holding a statement and then an `INSERT`, read as the first
statement's, and lines that end in a lone carriage return, which the reader does not take as line
ends. None of the dumps of mysqldump 8.4, mariadb-dump 11.4 and phpMyAdmin 5.2 read for this check
(2026-12-05, each tool in many of its export settings) has either shape. A dump made of lines the
walk passes over (empty lines, `VALUES` lines, `/**/`) reads up to about 4 times slower than rows
of a line each (32 MB in Node, 2026-12-05), and a dump of empty lines about 6 times slower than
plain rows in Firefox.

Each of these findings shows its work, so that the row can be found in the dump and checked by
hand. It names the first such row of the dump only, like the finding itself. The sentence gives the
place where the letters that were judged start, in bytes from the start of the dump (a `.sql.gz`
counts as unpacked, where an editor finds the place). When the run opens with a mail header or
escaped line breaks, the place is behind them; an escaped slash (`\/` in JSON) is a letter, and the
place can be one. Under the sentence, the finding quotes up to 60 bytes of the row's line before
that place and the first 16 characters from it, and nothing of the row after them; in mysqldump's
long `INSERT`, those 60 bytes can be the end of the row before. A line below shows up to the first
32 bytes the letters decode to, and for zlib another shows up to the first 32 its trial unpacked,
each followed by `…` when it was cut there. Printable ASCII is shown as it is, any other byte as
`\xNN`, and so are the backslash and the double quote. What is shown is the start of the data,
which the row's author chooses: the `<?php` that named a row can stand further in, and a zlib
stream can put anything first. A trial often unpacks nothing at all, and its line then says the
trial unpacked no bytes: the bytes it reads (at most 68 behind the header, the 64 and a checksum, and 22 in a run
of 32 letters) can end inside the stream's code tables, or the stream can hold only empty blocks.
Runs of a password hash's random letters were drawn behind a zlib header, 2,000,000 of each length
(2026-11-30): of those that passed the trial, 18 % of the runs of 32 letters and 36 % of those of 53
unpacked nothing. A whole loader packed with code tables that long can do the same. The "Not
checked" line of a spent trial budget gives the place of the first run it did not try, and quotes
it. A quoted row is the copy's own text: it can hold a login, or the row before, and for a password
hash taken for zlib the quote and the decoded bytes can give back the whole hash, with the login
beside it. That is why the page draws the quote and the bytes of a finding about the database only
after a click on "Show the database quote", and takes them out of the page again on the next click:
a saved page or a screenshot of the result holds no row the visitor did not show. The exported
report, masked by default, leaves them out of every finding about the database and keeps only their
place; with masking off, it holds them as the page shows them after that click, and so does the box
the page fills with the report when the browser refuses the clipboard. A new scan empties that box.
A row of a table of user accounts is never quoted: a table whose name ends in `users` or
`usermeta`, in any letter case, whatever prefix stands before it (`wp_`, `wp_2_` or a `wp` with no
`_`). Those tables hold password hashes, reset keys (`user_activation_key`, a time and a
`$generic$` hash while a reset is pending) and session tokens, in whatever format a hasher plugin
or a filter of WordPress picks, so the rule keys on the table and not on the shape of a hash. A
name that only ends the same way (`wp_superusers`) loses its quote too; one that goes on past those
letters (`wp_users_log`) keeps it. A row whose table the reader cannot name (an `UPDATE`, rows after
a closed statement, a name in a form it does not take, see above) could be an account's, so it is
not quoted either, and its sentence says the scanner could not tell its table. The finding keeps its table, its place and its size, and the page shows no button for
it; the quote, the decoded bytes and what a trial unpacked never leave the worker, so no report
holds them, masked or not. The reader does not split a row into its columns, so the whole row is
left out. This covers the quotes of the findings about files kept as base64. Other database
findings still name what they read wherever it stands: a script's host, the site's address, the
folders of active plugins.
A masked report still names some values from a dump, though it quotes no row: a table's name, an option's name, script hosts, missing plugin folders and the site's own
hosts.
Masking also covers an address whose domain a quoted line cuts short.

A long base64 text alone is not a finding, and that is narrow on purpose. The dumps of the test
copies (five sites, one of them packed three ways) gave none of these findings, and a row
planted in each of them was found (2026-11-21; the zlib finding and a planted zlib row,
2026-11-24). Those are fresh sites. What older sites with
years of plugins behind them keep in their rows was not measured. The one exception is an option
that no file of the copy names, below.

A copy without a dump gets that said under "Not checked", and so does a dump inside a zip found
in the copy: the database checks need the site around the dump, its plugins and its address.

### An option nobody names

A plugin names its options in its code: `get_option('wpseo')`, or a name it builds from a fixed
start, like `_transient_` and a hash. An option that holds kilobytes of base64 and whose name
stands in no file of the copy is read, if at all, by code that is not in the copy's files, which
is where a payload kept in the database wants its reader to be (a loader in another row, a name
built at run time). So a row of a table whose name ends in `options` (`wp_options`, `wp_2_options`
and on in a multisite, and the options tables some plugins keep, such as `wp_wpvivid_options`) is
amber when its value holds a run of at least 1,024 base64 letters (768 bytes) and the first 8
characters of its name (the whole name, when it is shorter) stand in no `.php`, `.js`, `.json`,
`.inc`, `.module`, `.html`, `.txt`, `.xml`, `.yml` or `.yaml` file of the copy that the scanner
reads, up to 8 MB each. Other files (`.css`, `.twig`, `.po`, files in a zip inside the copy, files
the scanner cannot read) are not looked in. The finding is named once per dump, with how many
such options it holds and one of their names. The idea, and the prefix as the unit, came from a
reader of the scanner on r/Wordpress.

The start of the name is looked for, not all of it, because a name a plugin builds at run time
is not in its files whole. On the copy with 30 plugins, 312 of its 766 option names were in no
file whole, and none was left once their first 8 characters were looked for. Any longer start
contains those 8, so a longer one would claim nothing more.

The rows are read out of the stream on their own, line by line, because the name can lie
kilobytes before the run and the run can cross pieces. The dumpers checked below escape a line
break inside a value, so a real one always ends a row. A line that starts with an `INSERT` or
`REPLACE` into an options table starts its rows, and its `VALUES` may stand on the next line. A
line that starts with `(` or `,(` goes on with the rows of an options statement that no `;` ended
on the line before (an empty line, a line of blanks however long, or a line holding only a `--`,
`#` or short `/* */` comment, keeps it open). Any other line is passed over, most of them by their first characters, before
anything is kept. Whatever follows the `;` that ends a statement on its line is no row of it.
The fields follow the statement's column list, else the columns of the table's `CREATE TABLE`
earlier in the dump, else WordPress's order; a table whose columns lack `option_name` or
`option_value` is not read. The first `CREATE TABLE` of a table counts until a `DROP TABLE` of it,
as on the server, where a second one fails or, with `IF NOT EXISTS`, does nothing. A `CREATE
TABLE` that names its database counts only for statements that name the same one. Past 4,096
columns (MySQL's own limit) a `CREATE TABLE` is not kept, and past 1,024 tables a new one has
WordPress's order. Strings in single and in double quotes, mysqldump's escapes, a doubled quote,
a value written as a hex literal (`0x` and digits in either case, after blanks or `_binary`,
which is how mariadb-dump, phpMyAdmin, UpdraftPlus, BackWPup and HeidiSQL write a binary column)
and brackets inside a field are read, and the run is counted on the value as the database stores it, with the
escaped line breaks and JSON's `\/` read through as above.

The dumpers checked: against what MariaDB 11.8 and MySQL 8 hold after loading 35 test rows built
to be hard to read (quotes, backslashes, `),(`, a fake `INSERT` inside a value, JSON, PEM line
breaks, a NUL, a UTF-8 name, an empty one, one of 191 characters), every row's name and its side
of the 1,024 limit came out the same, read whole and in pieces of 4,093 and 257 bytes, from
mariadb-dump in 22 sets of options (among them `--compatible=ansi`, where the table name is in
double quotes, `--skip-opt`, `--complete-insert`, a small net buffer, a server in
`NO_BACKSLASH_ESCAPES`), mysqldump 8 in 12, phpMyAdmin 5.2.3 in 5 export syntaxes, and the dump
writers of Duplicator (every value in double quotes), UpdraftPlus (a space before each row after
the first), BackWPup, WPvivid and All-in-One WP Migration, rebuilt from their PHP source, each also
with Windows line ends. The 1,168 options of a site with 54 plugins, dumped by mariadb-dump 11.4 in
11 sets of options (`--hex-blob` and data only among them), came out the same as well (2026-11-29;
a truth with one row changed came out different). The shape Sequel Ace writes (`VALUES` on a line
of its own, rows indented with a tab) is read in a test built from its source, and so are rows
whose value phpMyAdmin 5.2.3 exported from a binary column as hex (2026-11-30).

SQL can be written in shapes these dumpers do not write, and some tools do write them; those are
not read. Among them: a value computed in the statement (`X'...'`, `@variable`, `REPLACE()`,
`REPEAT()`, `SUBSTR()` and the like; `CONCAT()` of strings is read, and `SUBSTR()` can make the
name read differ from the one stored), `INSERT ... SET`, `INSERT ... SELECT`, the value an `ON
DUPLICATE KEY UPDATE` sets, `UPDATE` (phpMyAdmin can export a table as `UPDATE` statements),
`PREPARE` and `EXECUTE`, a row copied in through another table, a `VALUES` further away than the
next line, anything before the `INSERT` on its line (another statement, a `/* */` comment, a byte
order mark in front of the dump's first line), a comment at the start of a row's line, a comment
inside a row or between `VALUES` and the row that holds a `;`, `(`, comma or quote, or that stands
right before a hex literal (other comments there are read), a table name that stands more than 256
characters into its line, a `VALUES` or a row that stands more than 1,024 characters into its line
(behind blanks or a long comment), a hex literal of an odd number of digits, in brackets, behind a
sign or behind another introducer than `_binary` (`_utf8mb4`, `_latin1`), `USE` of another
database before the rows (the database counts only when a statement names it), a line break inside
a value that the dump does not escape, a dump that switches the session to `NO_BACKSLASH_ESCAPES`
itself, and lines that end in a lone carriage return. The columns are also read wrong after a `CREATE TABLE` the
server never runs (one inside a `/* */` comment that spans lines, or inside another table's value
with line breaks the dump does not escape), after `CREATE OR REPLACE TABLE`, and after an `ALTER
TABLE` that moves a column: the first `CREATE TABLE` the reader sees counts. Telling those apart
would need the whole SQL read as SQL, and a row that wants to go unseen has the cheaper ways listed
at the end of this section.

The copy's files are read only when a dump has such an option, once for all dumps. Up to 1,024
different starts of names in the whole copy, all its dumps together, are looked for in one pass,
and each dump keeps only those it holds. A dump whose name for a start differs from the first one
seen keeps its own, so that its finding names an option it holds; all dumps together keep at most
1,024 such names, and past them a finding names the first of its options it still has a name for,
or none. So a copy of thousands of dumps holds at most twice the names of one. A start that one dump
took costs nothing in the next, so many backups of one database share their places, and rows that
share a start take one place. Rows whose start comes after those are counted without a search, so a long
list of claimed decoys does not hide the row after them. The search stops after 60 s, as the other long
reads of a scan do: a copy can be built so that its text starts a name at every character. The
names not found by then are named in the finding as not looked for to the end. A copy that holds
no PHP file of a plugin, a theme or a mu-plugin (in `wp-content`) and none of WordPress itself
(`wp-includes`, `wp-admin`) gets a "Not checked" line instead, with how many such options its dump
holds: nothing there can tell whose they are. That is what a backup of the database alone is:
WPvivid puts a JSON file beside the dump, BackWPup a manifest and a readme, Duplicator its own
installer in `dup-installer/` (its classes include a `Plugins` folder, which does not count), and
neither an upload folder's guard `index.php` nor a `wp-config.php` names an option. A dump dropped
on the page by itself says so in its own sentence.

Measured with the scanner's own engine (offline, 2026-11-29) on seven honest copies: the five fresh
sites of the test copies, and one site of 54 plugins, its admin pages opened and every scheduled
task run, before and after 32 of those plugins were uninstalled. None gave the finding. The rows the
uninstalled plugins left behind are there (46 of 916 option names had no file left that names
them), but their longest base64 run is 128 letters. Each copy with three rows planted in its dump
gave the finding once, for the row under a random name, and not for the rows named
`_transient_feed_…` and `widget_text_…`, whose starts stand in WordPress's own files (measured again
2026-11-30). A dump of plain rows reads 1.1 to 1.25 times as long as in version 1.3.2, in Node.
Rows of an options table read 2.4 to 3.0 times as long as plain rows, and 4.4 times when their
values are hex literals; 32 MB built against the reader, every line of it two characters inside
an open statement, up to 5.1 times (1.2 s). A `CREATE TABLE` that never ends keeps no more than 4,096
names in memory. For the rest of the scan a dump costs a few hundred bytes, and eight more per
start it holds: 100,000 small dumps of one such row each peaked at 127 MB of heap, against 92 MB
for the same dumps without those rows. 2,000 dumps of 1,024 rows each, every dump with names of
its own, peaked at 26 MB of heap, about what the same dumps under one dump's names took (27 MB). The pass over the files took 2.8 to 4.4 s on the copy of
54 plugins (1.2 GB of files), and 7.5 s in a review's run on a synthetic copy of 41,708 files
(2 GB). In a browser several times slower than Node, a larger copy can reach the 60 s, and the
finding then says so.

Some honest options would get this finding, and not every kind is measured. Sites with years of
licence keys, connected accounts and pasted images keep such options, and one left behind by a
removed plugin would be named. A plugin can also join a name at run time from a prefix shorter than
8 characters: on the site of 54 plugins, 3 of its 1,168 option names are joined so (WP 2FA's
`wp_2fa_` and `_install_date`, All-In-One Security's `aios` and `_start_onboarding`), none of them
holding base64. A copy that holds the dump but not all the code that names its options (wp-content
without the core, a host's mu-plugins left out of the backup) misleads the finding the same way. A
plugin's options table of other columns is read in WordPress's order when the dump has no `CREATE
TABLE` the reader can use: a dump of the data only, or one written with `--skip-quote-names`, whose
column names stand bare.

It is easy to go around. A name that starts like one WordPress or a plugin of the copy uses
(`_transient_`, `widget_`, a plugin's prefix), a name of a few common letters, any file of the
copy that holds the name (the loader that reads it, too: then the loader itself is judged by the
code rules), a name a PHP file writes with an escape (`'it\'s_data'`), a run broken by a character
`base64_decode` skips, a value under 1,024 letters, or a row written in one of the shapes above
that are not read, gives no finding.

## Known attacks

`scanner/indicators.js` lists files from attacks that have been described in public. A file
of the listed size is hashed with SHA-256, and a match is red. A listed name is amber, because
renaming costs nothing. The list starts with the attack this scanner was written after: the
password stealer posing as a JPEG, and the zip it was sent in (89,770,565 bytes, SHA-256
`49163178…4014245c`, from VirusTotal's report of that hash on 2026-11-20). The zip's name,
`Archive.zip`, is too common to list.

Every entry of the copy of a listed size is hashed, whatever it is, so a zip lying in the copy is
compared before it is opened, and so is a zip inside that zip, which is never opened. The file
you choose on the page is checked too: when its size is a listed one, the whole file is hashed,
and a match is a red finding about the whole copy that says which file of the attack it is. A
file of any other size is not read a second time, so a copy of 2 GB is never hashed.

## What it says when it could not look

"Not checked" is its own list, next to red and amber, and it is never folded into "nothing
found". An encrypted entry lands there. So does a 7z, RAR, gzip, bzip2, xz, zstd, cab,
`.wpress` or phar archive (only zip and tar are opened, and gzip when it holds a tar or is the
database dump), an archive inside an archive inside the copy, and
anything past a limit: 64 MB unpacked per nested zip, 512 MB and 60 seconds for all of them,
200 nested zips, 50,000 entries in one. The finding names the limit. Reading media files
through has 60 seconds of its own; files it did not reach are counted there too. So is PHP the
reader gives up on, with one exception: in code that WordPress loads by itself such a file is
red, and so is one there that cannot be read at all, an encrypted one included
([why](#a-file-the-reader-gives-up-on)).

A result with no findings is not shown in green and is not called clean.

## What it does not catch: the full list

The README names the limits that matter for an ordinary backup. This is the full list. The
first group is about payloads, the next two about honest copies laid out in an unusual way, and
the last one needs an archive built on purpose to fool how names and folders are read.

### Hidden payloads

- A zip glued behind a compressed media file that unpacks to more than 64 MB. It has to be
  unpacked whole to be opened, so it lands under "Not checked" instead.
- A payload hidden inside a file that really is what its name says, when it is encrypted,
  compressed or packed into the pixels. A program with its header intact, a zip at the end and
  PHP at the start or the end are found; anything that has to be decoded first is not. The
  code that would decode it is what the PHP checks look for.
- A program kept in PHP in a form the scanner does not decode: split across several variables
  and glued at run time, compressed before it was encoded, or fetched from a database whose dump
  is not in the copy or keeps it in a form the dump check does not decode (see below).
- What packed code says once unpacked. `gzinflate(base64_decode('...'))` is flagged as a
  shape, but the scanner does not inflate the payload to read it. The shape knows `gzinflate`,
  `gzuncompress` and `gzdecode`; `zlib_decode` and `inflate_add` unpack the same data and are not
  on it.
- PHP in a file whose extension says nothing (`.bin`, `.dat`, no extension), loaded by a
  mu-plugin through a variable (`include $file;`) or a function call. A path written out in the
  `include` itself is amber. The mu-plugin is listed for reading either way.
- A mu-plugin that hands the work to a file in its own subfolder. That file is judged as
  unknown code, so a program started there is amber, not red. The mu-plugin itself is listed
  for reading.
- A launch name kept for a method whose class turns method calls into function calls
  (`__call`). The call through a variable inside it is still amber in a mu-plugin.
- A way of starting a program that is not on the list. That is why the mu-plugins and
  drop-ins are listed for reading, whatever the rules found, up to 300 files; a copy with
  more gets a count of the rest, not their names.
- Most of what a database can hide: administrator accounts added by hand, scheduled tasks, and
  code or files kept in a row in a way the base64 check does not read: compressed by
  `gzdeflate`, which leaves no mark, or encrypted before the base64; zlib written with a smaller
  window (a first byte of `08` to `68` instead of `78`: zlib writes `18` to `68` at every level,
  PHP 8.4 read all 24 such streams, 2026-11-29, and a hand-made `08 1d` as well) or a preset
  dictionary (`78 bb`), and MySQL's
  `COMPRESS()`, which puts four length bytes in front (zlib from `gzcompress` is named, but only
  its head is unpacked); a zlib stream under 24 bytes, which is under 32 letters as base64; PHP
  without `<?php` in the first 576 decoded bytes
  (a fragment meant for `eval`, or one that opens with `<?=` or a bare `<?`); a Windows program
  whose PE header lies further than that; a run whose first 988 characters hold too few letters
  for the header (600 escaped line breaks in front of it, say); base64 broken by anything other
  than escaped line breaks and slashes, such as a NUL byte or a space inside it; a backslash that
  was part of the stored value standing right before an `n` or `r` letter (`\\n` is read as a
  line break written by JSON); another encoding (URL-safe base64, hex); or a second file of a
  kind already named in the same dump. Only the checks listed above run on the dump.
- A dump packed in any other way than gzip: inside a zip (`.sql.zip`) it is only named,
  `.sql.bz2` or UpdraftPlus's encrypted `.gz.crypt` is not opened. Also, a dump whose name is
  none of the three above, and the rest of a packed dump past 4 GB unpacked.

### Unusual site layouts

- Code WordPress loads by itself from a folder that `wp-config.php` moves elsewhere
  (`WP_CONTENT_DIR`, `WPMU_PLUGIN_DIR`, `WP_LANG_DIR`; Bedrock's `app/` is one). The scanner
  knows those files by the folder names `wp-content`, `mu-plugins` and `languages`, so in a moved
  folder they are judged as code that cannot be compared. `wp-config.php` itself is listed.
- A site whose core in `wp/` keeps a `wp-content` of its own while `wp-config.php` points
  WordPress at the `wp-content` in the folder above, as Composer setups do. The archive cannot
  say which one is live, so the folder above is named as a copy that was not compared, and its
  `.maintenance` is listed.
- A WordPress kept inside another one's `wp-content`. Its `wp-config.php` and `.maintenance` are
  listed, but its mu-plugins and drop-ins are judged as code that cannot be compared.
- A site with no core whose `wp-config.php` lies in the folder above its `wp-content`, out of the
  web root. The folder of the `wp-config.php` is taken for the site, and the `wp-content` below it
  is named as not compared.
- A site with its core in `wp/` and a second WordPress at the same depth, such as `blog/`. The
  one the zip lists first is compared, and the other is named as another WordPress.
- A copy whose zip names every folder with a backslash, as some Windows tools write it. It is
  not compared with wordpress.org and the page says it does not look like WordPress, though its
  `wp-config.php`, `.maintenance`, mu-plugins, drop-ins and language files are still judged as
  code that WordPress loads by itself.

### Backups in parts

- A zip that is no WordPress at all but holds a folder named `plugins`, `themes`, `uploads`,
  `mu-plugins` or `languages`, or a file named like a drop-in (`db.php`, `install.php`), at its
  top. It is checked as the inside of `wp-content`, and the page says it looks like one.
- A part of a split backup whose plugin keeps a copy of the WordPress core in its folder, or
  that holds a name climbing out of the archive. The part is read as written: its plugins are
  not compared, and its mu-plugins and drop-ins are judged as code that cannot be compared.
- A `wp-content` folder kept inside the folder of a plugin or a theme in such a part, as W3 Total
  Cache keeps one. Its mu-plugins and drop-ins are that plugin's files, the same as in a full
  copy, so they are judged as code that cannot be compared and are not listed.
- A part of a split backup whose names are written with backslashes. It is checked as the inside
  of `wp-content`, but its plugins are not compared.

### Names and entries built to deceive

- Folder names that differ only in letter case, such as `Files/` and `files/`, are taken for one
  folder, as Windows takes them. On Linux they are two, and a `wp-config.php` in one of them can
  take off the list a file that WordPress on Linux reads.
- A file that keeps another off the list but that no unpacker writes as a usable file: an entry
  with a broken local header, a compression method or encryption the unpacker refuses, a name
  in the Unicode path field that differs from the main one, or a file named `languages` before a
  folder of that name. Most of these are named on the page as not checked; the last one is not.
- An archive that mixes entries made on Windows and on Linux. Info-ZIP turns `\` into `/` only
  for entries marked as made on Windows, so a name with `\` can keep a file off the list that
  Info-ZIP still writes where WordPress runs it.
- A decoy core, a `version.php` named so that only Windows writes it into `wp-includes`, can move
  the folder WordPress runs from and take that folder's `.maintenance` or `wp-config.php` off the
  list.
- A zip made by macOS Finder. Its `._` twins under `__MACOSX/` take no part in finding the site,
  but the twin of a mu-plugin or a language file is listed, and the twin of a picture gets the
  amber line for a picture that is not one.
- Two entries that land on one name once unpacked, such as `tool.php` and `./tool.php`. The
  pair is red as two entries under one name. Their other findings share that one name, a twin of
  a file that matches wordpress.org is passed over with it, and neither gets a SHA-256.
- A file whose own name holds ` » `, the separator this page puts between an archive and a file
  inside it. Where both readings are possible, the page takes the name for a file inside an
  archive. A finding about such a file names it as the zip writes it, but one about a folder with
  ` » ` in its name can be shown glued to the written name of another entry. Two files built to
  be shown under one such path can both show the hash of one of them.
- The SHA-256 of an archive found in the copy is shown on the first 300 red findings inside it;
  rows past that show none.

## How the page keeps its promise

Only a worker touches bytes from the archive. Its response carries
`Content-Security-Policy: connect-src 'none'`, so the code that reads your file has no way to
talk to the network. The page's own policy allows three hosts (api.wordpress.org,
downloads.wordpress.org, www.wpvulnerability.net) and nothing else: no analytics, no fonts
from a CDN, no images from elsewhere.

A test holds the page to that. It puts a marker into a file name, into PHP code and into the
database dump, records every request the page makes from loading to the report, and fails if
the marker shows up in any address, header or body, or if a request goes to any other host. A
copy of the page altered to send file names to api.wordpress.org, a host it may call, fails
that test.

All requests go through one function in `scanner/gateway.js`. It gets a plugin's folder name
and version from the worker, checks them against fixed formats (a folder name that cannot be
a wordpress.org slug is never sent), and fills them into one of six fixed address templates.
Every request is a line in the scan log, and the report lists the addresses. What comes back
is checked against a fixed shape too, before the worker or the page uses any of it.

The worker sends the page events of a fixed shape, and the page rejects any other. File names
come from whoever built the archive, so they are shown as text only, with control and
direction-override characters replaced by visible codes. Trusted Types are enforced, which
makes the browser itself throw on any attempt to insert text as markup.

`verify_live.py` checks a site against this repository. It downloads every file of `scanner/`
from the site and compares it byte for byte with your checkout, then compares two response
headers with `_headers`: the page's policy, and the policy on the scanner's own files. The
second is what leaves the worker without a network, and if a site lost it nothing on the page
would look different. The page's own HTML and CSS belong to the site. At helban.dev the page
also loads two small scripts of the site (one remembers in the tab where a visitor came from,
one opens the mobile menu); the script lists them with their hashes so that you can read them.

## Speed

Speed, 2026-11-14, Chromium, a 2 GB copy with 58,478 files (WordPress, 30 plugins, a database
dump, random "photos"): with the comparison and the vulnerability lookup on, file count on
screen after 0.13 to 0.14 s, scan finished in 25.7 to 26.2 s and the report at once, 101
requests, browser memory 0.53 to 0.56 GB above its level before the scan. The scan read 2.4 GB
from the 2 GB file: every picture is read from start to end, which for a compressed one means
unpacking all of it. With the pictures stored uncompressed the same copy took 23.2 to 24.2 s.
Before media files were read through (2026-11-13) the compressed copy took 17.3 to 18.9 s;
with the comparison off, every one of the copy's 35,398 PHP files is read as code, 18.3 s
measured then.

A packed dump, 2026-11-21: 514 MB of SQL as a 57 MB `.sql.gz` took 5.3 s in Chromium and 8.4 s
in Firefox; the same dump as a plain `.sql` took 3.6 to 3.7 s in Chromium. The unpacking alone runs
at about 280 MB of SQL a second in Node, where Node's own zlib does about 400.
