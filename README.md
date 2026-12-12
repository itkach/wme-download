# wme-download

Downloads [Wikimedia Enterprise snapshots](https://enterprise.wikimedia.com/docs/snapshot/),
the HTML of every article of a wiki, resuming where a download stopped.

It's one Python script, for Python 3.9 or later, which has `curl` do the
downloads, as Wikimedia Enterprise
[recommends](https://enterprise.wikimedia.com/docs/snapshot/#resumable-downloads).

## Running it

With [uv](https://docs.astral.sh/uv/), straight from GitHub:

    uvx --from git+https://github.com/itkach/wme-download wme-download login

or installed as the `wme-download` command, with `uv tool install` or
`pipx install`:

    uv tool install git+https://github.com/itkach/wme-download

Either way, it comes with the [keyring](https://pypi.org/project/keyring/)
package, which keeps your password (see [Logging in](#logging-in)). The
script also runs by itself, as `./wme_download.py`, with nothing but the
standard library, and keyring if it's installed for that Python.

## Usage

    wme-download login
    wme-download chunks enwiki_namespace_0 --out /path/to/enwiki_namespace_0
    wme-download snapshot itwiki_namespace_0 --out /path/to/itwiki_namespace_0

`chunks` downloads a snapshot as the chunks it's split into, a file each;
`snapshot` downloads it as one file. On a free account, each chunk
downloaded counts toward a monthly limit of 1,500 chunk downloads, and each
snapshot toward a limit of 30, so a large wiki, such as English Wikipedia,
is best downloaded in chunks, and a small one as a snapshot. Your account's
[dashboard](https://dashboard.enterprise.wikimedia.com/) shows what's left.

Run the same command again to go on after it stops. Files already
downloaded are skipped without a request. A file is downloaded into
`NAME.ETAG.part`, named for the version of the file it has, and renamed to
`NAME` when it's complete, so a download that stopped resumes from where it
did, unless the file has changed since. A directory holds files of one
version of a snapshot, recorded in its `_snapshot_info.json`: a newer
version goes into another directory.

## Logging in

`login` asks for your username and password and logs in. It keeps the
username in `~/.config/wme-download/config.json`, and the password in the
system keyring, if keyring is installed and the system has a keyring, as
macOS does and Linux desktops do, so the script can log in again when it needs to, about every
90 days. Without a keyring, the password isn't kept: run `login` again
then. `WME_USERNAME` and `WME_PASSWORD`, if set, are used instead.

## Tokens

Logging in gets an access token, which lasts a day, and a refresh token,
which gets new access tokens for 90 days. The script keeps them for the
next run, and logs in only when it has no refresh token that works, about
every 90 days, as Wikimedia Enterprise
[asks](https://enterprise.wikimedia.com/docs/authentication/#token-lifecycle).
They're kept in the system keyring too, or else in
`~/.config/wme-download/tokens.json`, which only you can read.

## Tests

    python3 -m unittest test_wme_download

They run the script, and curl, against a fake of the API.

## License

[0BSD](LICENSE): do what you want with it.
