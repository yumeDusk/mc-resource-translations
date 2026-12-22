# mc-resource-translations
Reviewed, signed community translation data for Minecraft resource descriptions

The stable feed starts at channel.json. Clients verify its Ed25519 signature
against a built-in public key before fetching data pinned to a commit.
An empty manifest is valid. Missing entries fall back to local translation providers.

Only reviewed, signed data batches are accepted. Do not post original text,
personal data, credentials or unreviewed submissions in issues or pull requests.
