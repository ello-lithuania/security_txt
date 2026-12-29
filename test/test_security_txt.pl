:- encoding(utf8).
:- use_module(library(plunit)).
:- use_module(library(aggregate)).
:- use_module(library(security_txt)).

:- begin_tests(security_txt).
now(T) :- parse_time('2027-01-01T00:00:00Z', iso_8601, T).
check(Text, F) :- now(T), security_txt_findings(Text, F, [now(T)]).
test(good, F == []) :- check("# hi\n\nContact: mailto:a@example.com\nExpires: 2027-06-01T00:00:00Z\n", F).
test(crlf, F == []) :- check("Contact: https://example.com/\r\nExpires: 2027-06-01T00:00:00+02:00\r\n", F).
test(fields, F == [field(1,contact,'tel:+1-201-555-0123')]) :- security_txt_fields("Contact:  tel:+1-201-555-0123 \n", F).
test(empty, F == [finding(0,missing_field(contact)),finding(0,missing_field(expires))]) :- check("", F).
test(expired, F == [finding(2,expired('2026-06-01T00:00:00Z'))]) :- check("Contact: https://e.com\nExpires: 2026-06-01T00:00:00Z", F).
test(far, F == [finding(2,expires_too_far('2029-06-01T00:00:00Z'))]) :- check("Contact: https://e.com\nExpires: 2029-06-01T00:00:00Z", F).
test(date, F == [finding(2,bad_date(tomorrow))]) :- check("Contact: https://e.com\nExpires: tomorrow", F).
test(http, F == [finding(1,not_https('http://e.com'))]) :- check("Contact: http://e.com\nExpires: 2027-06-01T00:00:00Z", F).
test(uri, F == [finding(1,not_uri('a@e.com'))]) :- check("Contact: a@e.com\nExpires: 2027-06-01T00:00:00Z", F).
test(repeated, F == [finding(3,repeated_field(expires))]) :- check("Contact: https://e.com\nExpires: 2027-06-01T00:00:00Z\nExpires: 2027-06-02T00:00:00Z", F).
test(other, F == [finding(3,unknown_field(foo)),finding(4,bad_line('no colon')),finding(5,empty_value(policy))]) :- check("Contact: https://e.com\nExpires: 2027-06-01T00:00:00Z\nFoo: 1\nno colon\nPolicy:", F).
test(signed, F == []) :- check("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nContact: https://e.com\nExpires: 2027-06-01T00:00:00Z\n-----BEGIN PGP SIGNATURE-----\n\nabc\n-----END PGP SIGNATURE-----\n", F).
:- end_tests(security_txt).
