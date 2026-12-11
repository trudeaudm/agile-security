from agile_audit.intake.nsloc import count_nsloc, solc_pragmas, strip_comments


def test_counts_code_lines_only():
    src = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/* block
   comment */
contract A { // trailing
    uint x; /* inline */ uint y;
}
"""
    assert count_nsloc(src) == 4


def test_comment_markers_inside_strings_are_kept():
    src = 'string s = "http://x.y/*not a comment*/";\n'
    assert strip_comments(src) == src
    assert count_nsloc(src) == 1


def test_pragmas():
    assert solc_pragmas("pragma solidity >=0.8.0 <0.9.0;\n// pragma solidity 0.4.0;") == [
        ">=0.8.0 <0.9.0"
    ]
