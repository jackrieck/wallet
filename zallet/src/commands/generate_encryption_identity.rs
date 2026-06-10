use std::fmt::Write as _;
use std::io::Write as _;

use abscissa_core::Runnable;
use age::secrecy::ExposeSecret;
use secrecy::Zeroize;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::io::AsyncWriteExt;

use crate::{
    cli::GenerateEncryptionIdentityCmd,
    commands::AsyncRunnable,
    error::{Error, ErrorKind},
    fl,
    prelude::*,
};

impl AsyncRunnable for GenerateEncryptionIdentityCmd {
    async fn run(&self) -> Result<(), Error> {
        let config = APP.config();
        let _lock = config.lock_datadir()?;

        let path = config.encryption_identity();
        if path.exists() {
            return Err(ErrorKind::Generic
                .context(fl!(
                    "err-generate-identity-exists",
                    path = path.display().to_string(),
                ))
                .into());
        }

        let identity = age::x25519::Identity::generate();
        let pubkey = identity.to_public();

        // Render the identity file in the same format as `rage-keygen`.
        let mut identity_file = String::new();
        let now = OffsetDateTime::now_utc();
        if let Ok(created) = now.replace_nanosecond(0).unwrap_or(now).format(&Rfc3339) {
            writeln!(identity_file, "# created: {created}").expect("infallible");
        }
        writeln!(identity_file, "# public key: {pubkey}").expect("infallible");
        writeln!(identity_file, "{}", identity.to_string().expose_secret()).expect("infallible");

        let file_contents = if self.passphrase {
            // Encrypt the identity file to a passphrase, in the same format as
            // `rage -p <(rage-keygen)`.
            let passphrase = match age::cli_common::read_or_generate_passphrase() {
                Ok(age::cli_common::Passphrase::Typed(passphrase)) => passphrase,
                Ok(age::cli_common::Passphrase::Generated(passphrase)) => {
                    eprintln!("{}", fl!("cmd-generate-identity-autogen-passphrase"));
                    eprintln!("    {}", passphrase.expose_secret());
                    passphrase
                }
                Err(e) => {
                    return Err(ErrorKind::Generic
                        .context(fl!(
                            "err-generate-identity-passphrase",
                            error = e.to_string(),
                        ))
                        .into());
                }
            };

            let recipient = age::scrypt::Recipient::new(passphrase);
            let encryptor =
                age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
                    .map_err(|e| ErrorKind::Generic.context(e))?;

            fn encrypt_identity_file(
                encryptor: age::Encryptor,
                identity_file: &str,
            ) -> Result<Vec<u8>, age::EncryptError> {
                let mut ciphertext = vec![];
                let mut writer = encryptor.wrap_output(age::armor::ArmoredWriter::wrap_output(
                    &mut ciphertext,
                    age::armor::Format::AsciiArmor,
                )?)?;
                writer.write_all(identity_file.as_bytes())?;
                writer.finish()?.finish()?;
                Ok(ciphertext)
            }

            let result = encrypt_identity_file(encryptor, &identity_file);
            identity_file.zeroize();
            result.map_err(|e| ErrorKind::Generic.context(e))?
        } else {
            let plaintext = identity_file.as_bytes().to_vec();
            identity_file.zeroize();
            plaintext
        };

        // Create the identity file, ensuring it is only readable by the current user
        // (matching the behaviour of `rage-keygen -o`).
        let mut options = tokio::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut f = options
            .open(&path)
            .await
            .map_err(|e| ErrorKind::Generic.context(e))?;
        f.write_all(&file_contents)
            .await
            .map_err(|e| ErrorKind::Generic.context(e))?;

        println!(
            "{}",
            fl!(
                "cmd-generate-identity-written",
                path = path.display().to_string(),
            )
        );
        println!(
            "{}",
            fl!("cmd-generate-identity-pubkey", pubkey = pubkey.to_string())
        );
        println!(
            "{}",
            fl!(
                "cmd-generate-identity-next",
                init_cmd = format!(
                    "zallet -d {} init-wallet-encryption",
                    config.datadir().display(),
                ),
            )
        );

        Ok(())
    }
}

impl Runnable for GenerateEncryptionIdentityCmd {
    fn run(&self) {
        self.run_on_runtime();
    }
}
