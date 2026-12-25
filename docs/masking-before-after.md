# Before and After: Masking Example

Omna replaces sensitive information in text with tokens before it reaches an AI provider.

### Before masking

```text
Please investigate the deployment issue. Contact jane.doe@example.com
and use AWS access key AKIAIOSFODNN7EXAMPLE to check the service.
```

### After masking

```text
Please investigate the deployment issue. Contact [EMAIL_1]
and use AWS access key [SECRET_AWS_KEY_1] to check the service.
```

The email address and AWS access key are replaced with numbered tokens, so the original sensitive values are not exposed to the AI provider.

*All values in this example are fictional.*
