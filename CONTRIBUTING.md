# Feedback and local development

We welcome bug reports, suggestions and reproducible observations through
[GitHub Issues](https://github.com/OpenDRP/opendrp-connectors/issues).
Include the package and SDK versions, expected behavior and what happened.
Use synthetic examples. Keep credentials, provider exports, personal data and
private deployment details out of reports.

We currently do not accept external patches or pull requests for code, tests,
workflows, documentation or artwork. Please describe the problem in your own
words. Feedback does not transfer ownership or grant permission to incorporate
someone else's code. There is no contributor license agreement.

You can maintain a fork and make your own changes under the
[applicable terms](LICENSING.md). Follow the [build and check instructions](README.md#build-and-check)
for the revision you are working with. Keep the SDK kit outside the checkout
and verify its checksums. Use isolated fixtures for tests. Do not contact
providers or use real credentials in tests.

Maintainers review dependency updates and their hashes, provider conditions
and affected packages before changing a pin. Keep the [license](LICENSE),
[attribution](NOTICE) and applicable third-party terms with distributed copies.
