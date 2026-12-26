> यह पेज अंग्रेज़ी README के quickstart — install, start और पहला masking check — का हिन्दी अनुवाद है। मूल अंग्रेज़ी संस्करण: [README.md → Install](../README.md#install-macos-apple-silicon-linux-x86_64aarch64)।

## इंस्टॉल (macOS Apple Silicon, Linux x86_64/aarch64)

```sh
curl -fsSL https://omna.dev/cli/install.sh | bash
```

यह `omna` command इंस्टॉल करता है ([uv](https://docs.astral.sh/uv/) के ज़रिए), Claude Code को wire करता है, और proxy शुरू कर देता है।

### इंस्टॉलर स्क्रिप्ट को shell में pipe किए बिना

किसी इंटरनेट स्क्रिप्ट को सीधे shell में pipe करना यानी उसे पढ़ने से पहले ही चला देना। अगर यह बात खटकती है — और एक privacy tool के लिए यह शंका जायज़ है — तो ऐसा करने की ज़रूरत आपको कभी नहीं है। इंस्टॉलर जो भी step उठाता है, वे सब आप खुद भी उठा सकते हैं:

```sh
# 1. Read the script first, if you want to see what the one-liner does.
curl -fsSL https://omna.dev/cli/install.sh -o install.sh && less install.sh

# 2. Or skip it entirely — this is all it really does:
uv tool install --python 3.12 omna-plugin        # or: pipx install omna-plugin
omna init            # Claude Code: ANTHROPIC_BASE_URL in ~/.claude/settings.json + a SessionStart hook
omna start -d        # background proxy on 127.0.0.1:7788
omna status
```

इंस्टॉलर का अपना कोई privileged step नहीं है: अगर आपके पास `uv` नहीं है तो वह उसे इंस्टॉल करता है, ऊपर वाला `uv tool install` चलाता है, और `omna init` कॉल करता है। `sudo` सिर्फ़ `omna init` माँगता है, चलाने से पहले वह पूरे commands प्रिंट करता है, और `omna uninstall` यह सब वापस पलट देता है।

### या Homebrew के साथ

```sh
brew tap gaurjin/omna https://github.com/gaurjin/omna-plugin
brew install --cask omna
```

यह एक single self-contained binary इंस्टॉल करता है — Python, हर dependency और masking engine अंदर ही baked — जो हमारी Developer ID से signed है और Apple द्वारा notarized है। दो commands इसलिए, क्योंकि recipe अलग tap के बजाय इसी repo में रहती है; कारण [docs/homebrew.md](homebrew.md) में हैं, और signature खुद जाँचने का तरीका [docs/signing.md](signing.md) में।

Omna हटाने के लिए `omna uninstall` चलाएँ, पहले `brew uninstall` नहीं — Homebrew Omna की Mac proxy setting, certificate और Claude Code settings वापस नहीं कर सकता; `omna uninstall` यह सब करता है और फिर प्रोग्राम भी हटा देता है।

`omna init` तब **aider**, **Codex CLI**, **VS Code** (Copilot Chat और उस जैसे chat extensions) और **Continue** को भी अपने-आप wire कर देता है — हर एक को सिर्फ़ तब, जब वह पहले से installed/configured हो; जो tool आपके पास नहीं है, उसके लिए कुछ नहीं जोड़ा जाता। किसी tool को बाद में जोड़ना हो, या जो अभी आपके पास नहीं है: `omna enable aider` / `codex` / `continue`; `omna disable` इसे वापस पलट देता है। VS Code फ़िलहाल सिर्फ़ Mac पर है (`omna init` का Mac step); पूरी सूची के लिए [omna.dev/help/plugin-supported-tools](https://omna.dev/help/plugin-supported-tools) देखें — इसमें वे tools भी हैं जो सिर्फ़ in-app setting देते हैं (Cline, Windsurf — एक line, एक बार, tool के अंदर टाइप करें) और वे जो अभी support नहीं हैं, साथ में असली कारण।

Cline और Windsurf सिर्फ़ in-app setting देते हैं (`http://127.0.0.1:7788` / `/v1` paste करें — exact menu path के लिए ऊपर दिया गया docs link देखें)। कोई भी custom SDK app वही address हाथ से इस्तेमाल करता है:

```sh
export ANTHROPIC_BASE_URL=http://127.0.0.1:7788   # Anthropic SDK
export OPENAI_BASE_URL=http://127.0.0.1:7788/v1   # OpenAI SDK
```

## 30 सेकंड में आज़माएँ

```sh
omna mask "email jane.doe@example.com, key AKIAIOSFODNN7EXAMPLE, phone 212-555-0199"
# email [EMAIL_1], key [SECRET_AWS_KEY_1], phone [PHONE_1]

omna mask --realistic "email jane.doe@example.com, key AKIAIOSFODNN7EXAMPLE, phone 212-555-0199"
# email robert.jones@example.org, key [SECRET_AWS_KEY_N], phone 415-555-0128
#  ...the key stays a label on purpose. See "Two masking styles" below.

omna log         # one line per request: time, app, where it went, what was hidden (and "NOT masked: ..." for anything Omna could not read)
omna log --verify
```

पहली command numbered tokens लौटाती है (`[EMAIL_1]`, `[SECRET_AWS_KEY_1]`, `[PHONE_1]`); दूसरी `--realistic` वाली उन्हीं values के लिए realistic fake values देती है, सिर्फ़ key को छोड़कर — key जान-बूझकर label ही रहती है। दोनों styles क्यों हैं, यह README के "Two masking styles" में समझाया गया है। `omna log` हर request की एक line दिखाता है: समय, route, status, ms, और क्या masked हुआ — जो Omna पढ़ नहीं सका उसके लिए `NOT masked: ...`; `omna log --verify` receipts की जाँच करता है।
