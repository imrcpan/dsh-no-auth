# dsh-no-auth

Close DSH token auth, use caddy or nginx auth as your own risk.

## Install

```sh
# Web app profile
dsh plugin --profile web add github:imrcpan/dsh-no-auth

# Desktop app profile
dsh plugin --profile desktop add github:imrcpan/dsh-no-auth
```

Or use other home path:

```sh
DSH_HOME=/path/to/some dsh plugin --profile web add github:imrcpan/dsh-no-auth
```

Then restart DSH and open the plain address, without a token.

### Uninstall

```sh
dsh plugin --profile web remove dsh-no-auth
```

Then restart. The next browser session needs the tokenized URL again.

## License

Fork from [https://github.com/SummerSec/dsh-web-auth](https://github.com/SummerSec/dsh-web-auth)

MIT — see [LICENSE](LICENSE).
