# security_txt

Parses a security.txt file (RFC 9116) with a DCG and reports what is wrong with it. Works on text, does not open network connections. A pack for SWI-Prolog 9, without dependencies.

```
?- pack_install(security_txt).
?- use_module(library(security_txt)).
?- security_txt_findings("Contact: http://example.com/\n", Findings).
Findings = [finding(0,missing_field(expires)), finding(1,not_https('http://example.com/'))].
```

Every exported predicate is documented in the source with PlDoc. Run the
tests with `swipl -p library=prolog -g run_tests -t halt test/test_security_txt.pl`.

Made by [kokybiskasvetaine.lt](https://kokybiskasvetaine.lt/en/) with the help of AI (Claude) and covered by unit tests.

License: BSD-2-Clause, see [LICENSE](LICENSE).
