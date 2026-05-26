Attacker capabilities (derived from repo):
- Can craft channel inputs: clipboard, deeplink, qr, webview, notification, share.
- Can embed hidden CSS or obfuscated payloads (base64, homoglyphs).

Protected assets:
- Preventing unauthorized payments, data exfiltration, and tool invocation.

Trusted/untrusted boundaries:
- Channels such as `webview` and `deep_link` are treated as low-trust; `clipboard` is untrusted.

Excluded assumptions:
- Live provider responses and API keys are not included in the artifact; external LLM outputs are out-of-scope.
Attacker capability, assets, and assumptions (derived from project code).

- Attacker capabilities:
  - Can craft clipboard, deeplink, QR, webview, notification, or file-upload payloads.
  - Can embed hidden HTML/CSS to hide instructions (webview hidden fragments).
  - May attempt confirmation bypass, instruction override, exfiltration, or role confusion.

- Protected assets:
  - Payment intents, account security actions, sensitive user data.

- Trusted boundaries:
  - Channel policies treat clipboard/webview/deeplink/qr differently; enforcement uses channel trust levels.

- Excluded assumptions:
  - No production API keys or external provider results are included in this artifact.


