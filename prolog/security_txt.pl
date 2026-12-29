:- module(security_txt,
          [ security_txt_fields/2,      % +Text, -Fields
            security_txt_findings/2,    % +Text, -Findings
            security_txt_findings/3     % +Text, -Findings, +Options
          ]).
:- use_module(library(error)).
:- use_module(library(option)).
:- use_module(library(uri)).
:- use_module(library(dcg/basics)).

/** <module> security.txt parser and checker

Follows RFC 9116. The text of a file with an OpenPGP cleartext signature
is checked too, but the signature itself is not verified.
*/

%!  security_txt_fields(+Text, -Fields) is det.
%
%   Fields is a list of field(Line, Name, Value). Name is a lowercase
%   atom and Value is an atom without surrounding white space. Comments,
%   empty lines and lines that are not fields are left out.

security_txt_fields(Text, Fields) :-
    numbered_lines(Text, Lines),
    findall(field(N, Name, Value),
            ( member(N-Line, Lines),
              parse_line(Line, field(Name, Value))
            ),
            Fields).

%!  security_txt_findings(+Text, -Findings) is det.
%!  security_txt_findings(+Text, -Findings, +Options) is det.
%
%   Findings is a sorted list of finding(Line, Problem). Line is 0 for a
%   problem of the whole file. An empty list means no problem was found.
%   Problem is one of
%
%     - missing_field(Name)     `contact` or `expires` is absent
%     - repeated_field(Name)    `expires` or `preferred-languages` repeats
%     - bad_line(Line)          neither a field, a comment nor empty
%     - unknown_field(Name)     not registered by RFC 9116
%     - empty_value(Name)
%     - bad_date(Value)
%     - expired(Value)
%     - expires_too_far(Value)  more than a year ahead
%     - not_https(Value)
%     - not_uri(Value)
%
%   Options:
%
%     - now(+TimeStamp)
%       Time to compare Expires with, default the current time.

security_txt_findings(Text, Findings) :-
    security_txt_findings(Text, Findings, []).

security_txt_findings(Text, Findings, Options) :-
    get_time(Current),
    option(now(Now), Options, Current),
    must_be(number, Now),
    numbered_lines(Text, Lines),
    security_txt_fields(Text, Fields),
    findall(finding(N, Problem),
            ( problem(Fields, Now, N, Problem)
            ; member(N-Line, Lines),
              parse_line(Line, Kind),
              Kind == bad,
              Problem = bad_line(Line)
            ),
            Findings0),
    sort(Findings0, Findings).

problem(Fields, _, 0, missing_field(Name)) :-
    member(Name, [contact, expires]),
    \+ memberchk(field(_, Name, _), Fields).
problem(Fields, _, N, repeated_field(Name)) :-
    member(Name, [expires, 'preferred-languages']),
    findall(L, member(field(L, Name, _), Fields), [_|Again]),
    member(N, Again).
problem(Fields, Now, N, Problem) :-
    member(field(N, Name, Value), Fields),
    (   \+ known_field(Name)
    ->  Problem = unknown_field(Name)
    ;   Value == ''
    ->  Problem = empty_value(Name)
    ;   value_problem(Name, Value, Now, Problem)
    ).

known_field(expires).
known_field('preferred-languages').
known_field(Name) :-
    uri_field(Name).

uri_field(acknowledgments).
uri_field(canonical).
uri_field(contact).
uri_field(encryption).
uri_field(hiring).
uri_field(policy).

value_problem(expires, Value, Now, Problem) :-
    !,
    (   expiry_stamp(Value, Stamp)
    ->  (   Stamp =< Now
        ->  Problem = expired(Value)
        ;   Stamp > Now+366*86400
        ->  Problem = expires_too_far(Value)
        )
    ;   Problem = bad_date(Value)
    ).
value_problem(Name, Value, _, Problem) :-
    uri_field(Name),
    uri_components(Value, Components),
    uri_data(scheme, Components, Scheme0),
    (   (   var(Scheme0)
        ;   sub_atom(Value, _, _, _, ' ')
        )
    ->  Problem = not_uri(Value)
    ;   downcase_atom(Scheme0, http)
    ->  Problem = not_https(Value)
    ).

expiry_stamp(Value, Stamp) :-
    atom_codes(Value, Codes),
    phrase(date_time, Codes),
    upcase_atom(Value, Upper),
    parse_time(Upper, iso_8601, Stamp).

date_time -->
    digits_n(4), "-", digits_n(2), "-", digits_n(2),
    ( "T" ; "t" ), !,
    digits_n(2), ":", digits_n(2), ":", digits_n(2),
    ( ".", digits([_|_]) ; [] ),
    ( "Z" ; "z" ; ( "+" ; "-" ), digits_n(2), ":", digits_n(2) ),
    !.

digits_n(0) --> !, [].
digits_n(N) --> digit(_), { N1 is N-1 }, digits_n(N1).

%   parse_line(+Line, -Result): Result is `skip`, `bad` or
%   field(Name, Value).

parse_line(Line, Result) :-
    atom_codes(Line, Codes),
    phrase(line(Result), Codes),
    !.

line(skip) --> blanks, eos, !.
line(skip) --> "#", !, remainder(_).
line(field(Name, Value)) -->
    field_name([C|Cs]), ":", !,
    remainder(Rest),
    { atom_codes(Name0, [C|Cs]),
      downcase_atom(Name0, Name),
      atom_codes(Value0, Rest),
      normalize_space(atom(Value), Value0)
    }.
line(bad) --> remainder(_).

field_name([C|Cs]) --> [C], { C > 0x20, C < 0x7f, C =\= 0': }, !, field_name(Cs).
field_name([]) --> [].

%   numbered_lines(+Text, -Lines): Lines is a list of Number-Line atoms.
%   In a signed file, only the signed text is returned.

numbered_lines(Text, Lines) :-
    must_be(text, Text),
    split_string(Text, "\n", "", Raw),
    findall(N-Line,
            ( nth1(N, Raw, S0),
              ( string_concat(S1, "\r", S0) -> true ; S1 = S0 ),
              atom_string(Line, S1)
            ),
            All),
    signed_part(All, Lines).

signed_part([_-'-----BEGIN PGP SIGNED MESSAGE-----'|Rest], Lines) :-
    append(_, [_-''|Body], Rest),
    !,
    (   append(Signed, [_-'-----BEGIN PGP SIGNATURE-----'|_], Body)
    ->  true
    ;   Signed = Body
    ),
    maplist(undash, Signed, Lines).
signed_part(Lines, Lines).

undash(N-Line0, N-Line) :-
    (   atom_concat('- ', Line, Line0)
    ->  true
    ;   Line = Line0
    ).
