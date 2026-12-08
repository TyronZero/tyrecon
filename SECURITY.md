# Security policy

Use tyrecon only within an authorized scope (see DISCLAIMER.md). Do not include secrets, client data or sensitive domains in public issues. For a suspected vulnerability in the tool, use GitHub's private vulnerability reporting if it is enabled for the repository; otherwise contact the maintainer through an agreed private channel.

The default profile runs DNS and web checks; run it only with authorization for the target. Local reports may contain sensitive asset information and should be protected accordingly. Automatic exploitation and evasion are outside the project scope.

HTTPS requests verify the server certificate first. When that fails for a certificate reason, tyrecon makes one bounded diagnostic request to the same host with certificate verification disabled, without a cookie jar and without following redirects. This intentional exception keeps the certificate, headers and page fingerprint available for investigation. The response is marked `cert_error`; names learned from it are labelled unverified and content-derived findings are informational. Do not treat that content as authenticated evidence. The normal client always verifies certificates.
