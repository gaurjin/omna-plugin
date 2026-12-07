# FAQ

## Does Omna work offline, and is any data sent anywhere?

Omna runs as a small local proxy on your own machine (`127.0.0.1`, port 7788), and the masking happens there, so it does not need a cloud service to work. It masks secrets and personal data in your prompt before the prompt goes to the AI, so the AI never sees the real values. Nothing you type is sent to Omna: there is no Omna cloud collecting your prompts, and your requests go only to the provider you were already using, so the AI call itself still needs a connection. The one thing Omna sends is a count of installs and uninstalls (a random id and the version, nothing else); see [what Omna sends and to whom](../README.md#what-omna-sends-and-to-whom). To get started, follow the [quickstart in the README](../README.md).
