# Contributing

Describe the problem and expected behavior before making large changes. Use synthetic fixtures and authorized local services for testing. Do not attach real credentials, private source files, or unredacted target reports to issues.

Install the requirements and run the commands in the README. Add regression tests when changing URL normalization, DNS validation, scope restrictions, redirect handling, worker lifetimes or reporting confidence. Keep findings evidence-based and distinguish heuristic matches from confirmed behavior.

Explain non-obvious security decisions in docstrings or short comments. Do not disable TLS verification or expand private-network access to make a test pass. Keep external intelligence opt-in. Include testing and known limitations in pull request descriptions.
