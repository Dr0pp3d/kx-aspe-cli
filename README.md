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

## How it works

The `kx-aspe` command-line utility (CLI) is able to create Ariadne profiles and store the data as TOML files in the system-correct XDG-defined data directory. The user is given the choice to generate a new Ed25519 key or do so later.

The CLI is able to manage the profiles by setting additional information and adding/removing identity claims.

The CLI is able to inspect profiles stored on the system and give an overview of their data.

The CLI is able to generate proofs (both direct and hashed).

The CLI is able to upload your profile to a ASPE-compatible server (running [aspe-server-rs](https://codeberg.org/keyoxide/aspe-server-rs) or similar software). To do so, the CLI generates a JSON-Web-Signature containing all the necessary data and sends it to a ASPE server.

If the upload is successful, the ASPE server should return the URI that it assigned to that profile. If detected, the CLI will propose to store the URI in the profile, which will enable the CLI to update the uploaded profile instead of uploading it to and receiving yet another URI.

Note that uploaded profiles can only be updated when signed by the same key. If you lose or replace your current key, you will need to upload your profile as "new" and receive a new distinct URI. You won't be able to delete your old uploaded profile either, as this too requires the original key.

## Warnings

### Plaintext keys

The cryptographic keys are NOT stored in on your system for security reasons. This means you will need to treat the cryptographic key as a password: it will be shown once during the profile generation, after which you should store it safely on your system, preferably using a password manager. Once you want to upload your profile to a server, you will be asked for the cryptographic key.

## Roadmap

- [ ] Support NO_COLOR=1
- [ ] Support parsing incoming profiles
- [ ] Support verifying identity claims
