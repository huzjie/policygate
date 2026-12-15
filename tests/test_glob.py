"""通配匹配测试。每个用例对应一次真实修复。"""
from __future__ import annotations

import unittest

from policygate.contract.glob_match import (has_wildcard_segment, is_literal,
                                             match, match_any, seg_match,
                                             split_segments, value_match)


class TestSegMatch(unittest.TestCase):
    def test_exact(self):
        self.assertTrue(match("git.push", "git.push"))

    def test_star_single_segment(self):
        self.assertTrue(match("git.*", "git.push"))
        self.assertFalse(match("git.*", "git.push.force"))

    def test_star_not_cross_segment(self):
        # 修复 #1：* 曾经跨段，导致 /work/* 放行 /work/a/b.csv
        self.assertFalse(match("/work/*", "/work/a/b.csv", sep="/"))
        self.assertTrue(match("/work/*", "/work/a.csv", sep="/"))

    def test_double_star_multi_segment(self):
        self.assertTrue(match("fs:read.**", "fs:read.a.b.c"))
        self.assertTrue(match("fs:read.**", "fs:read.a"))

    def test_embedded_globstar_is_not_segment_wildcard(self):
        # 修复 #3：read:** 是一个普通段，带冒号前缀，不是跨段通配
        self.assertFalse(match("fs:read:**", "fs:read:x.y"))
        self.assertTrue(match("fs:read:**", "fs:read:x"))

    def test_double_star_zero_segment(self):
        self.assertTrue(match("a.**", "a"))

    def test_double_star_global(self):
        self.assertTrue(match("**", "anything.at.all"))
        self.assertTrue(match("**", "x"))

    def test_leading_literal_before_doublestar(self):
        # 修复 #2：前缀比较误伤 ** 开头
        self.assertTrue(match("a.**", "a.x.y"))

    def test_question_single_char(self):
        self.assertTrue(match("a?c", "abc"))
        self.assertFalse(match("a?c", "ac"))

    def test_inner_star_inside_segment(self):
        self.assertTrue(match("deploy.pro*", "deploy.prod"))
        self.assertFalse(match("deploy.pro*", "deploy.prod.extra"))

    def test_colon_separator(self):
        self.assertTrue(match("repo:acme/*", "repo:acme/api", sep=":"))
        self.assertFalse(match("repo:acme/*", "repo:other/api", sep=":"))

    def test_dot_separator_default(self):
        self.assertTrue(match("role:ops", "role:ops"))
        self.assertFalse(match("role:ops", "role:ops2"))

    def test_any(self):
        self.assertTrue(match_any(["a.b", "c.*"], "c.d"))
        self.assertFalse(match_any(["a.b"], "c.d"))

    def test_is_literal(self):
        self.assertTrue(is_literal("git.push"))
        self.assertFalse(is_literal("git.*"))

    def test_has_wildcard_segment(self):
        self.assertTrue(has_wildcard_segment("git.*"))
        self.assertFalse(has_wildcard_segment("git.push"))

    def test_split_segments(self):
        self.assertEqual(split_segments("a.b.c"), ("a", "b", "c"))

    def test_seg_match_direct(self):
        self.assertTrue(seg_match(["a", "**", "z"], ["a", "b", "c", "z"]))
        self.assertFalse(seg_match(["a", "*"], ["a", "b", "c"]))

    def test_empty_pattern_no_match_unless_equal(self):
        self.assertFalse(match("", "x"))

    def test_case_sensitive(self):
        self.assertFalse(match("Git.Push", "git.push"))


class TestValueMatch(unittest.TestCase):
    """值级匹配（条件运算符用），修复 #2：release/* 被当精确串。"""

    def test_exact_no_wildcard(self):
        self.assertTrue(value_match("main", "main"))
        self.assertFalse(value_match("main", "main2"))

    def test_trailing_star_is_prefix(self):
        self.assertTrue(value_match("release/*", "release/1.2"))
        self.assertFalse(value_match("release/*", "feature/release/1"))

    def test_leading_star_is_suffix(self):
        self.assertTrue(value_match("*.csv", "a.csv"))
        self.assertFalse(value_match("*.csv", "a.csv.bak"))

    def test_wrapped_star_is_contains(self):
        self.assertTrue(value_match("*prod*", "deploy-prod-eu"))

    def test_star_matches_all(self):
        self.assertTrue(value_match("*", "anything"))

    def test_inner_wildcard_generic(self):
        self.assertTrue(value_match("v?.x", "v1.x"))
        self.assertFalse(value_match("v?.x", "v1.y"))

    def test_case_sensitive(self):
        self.assertFalse(value_match("Release/*", "release/1"))


if __name__ == "__main__":
    unittest.main()
