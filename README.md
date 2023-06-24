# kx-web-cli

Keyoxide profile generator CLI using ASPE

!!! SOFTWARE IN ALPHA STAGE, USE AT YOUR OWN RISK !!!

## Usage

To build, run:

```sh
cargo build --release
mv ./target/release/kx-aspe ./
```

To manage a profile, run:

```sh
# Create a new profile (with the "default" name)
kx-aspe init
# Add an identity claim (see directly below) to your profile
kx-aspe add claim https://domain.tld
# Upload your profile (see "How it works" below) to a ASPE server (you will be asked which one)
kx-aspe upload
# Create a second profile with a different name
kx-aspe init -p my_second_profile
```

### Development

To run the tool during development, run:

```sh
cargo run
```

Then run the same commands as above, but as follows

```sh
# Create a new profile (with the "default" name)
cargo run -- init
# ...
```

Be sure to replace `https://domain.tld` with your identity claim. For more information, visit the [Keyoxide documentation](https://docs.keyoxide.org).

## Roadmap

- [ ] Support NO_COLOR=1
- [ ] Support parsing incoming profiles
- [ ] Support verifying identity claims
