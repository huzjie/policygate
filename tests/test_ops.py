"""条件运算符测试。多值属性的否定语义是这里最核心的回归点。"""
from __future__ import annotations

import unittest

from policygate.engine.ops import evaluate_op


class TestPositiveOps(unittest.TestCase):
    def test_eq_scalar(self):
        self.assertTrue(evaluate_op("eq", ["ops"], ["ops"]))
        self.assertFalse(evaluate_op("eq", ["ops"], ["admin"]))

    def test_eq_wildcard(self):
        self.assertTrue(evaluate_op("eq", ["deploy.prod"], ["deploy.*"]))
        self.assertFalse(evaluate_op("eq", ["deploy.prod"], ["deploy.*.x"]))

    def test_in(self):
        self.assertTrue(evaluate_op("in", ["admin"], ["admin", "ops"]))
        self.assertFalse(evaluate_op("in", ["guest"], ["admin", "ops"]))

    def test_gt_lt(self):
        self.assertTrue(evaluate_op("gt", [5], [3]))
        self.assertFalse(evaluate_op("gt", [3], [5]))
        self.assertTrue(evaluate_op("lt", [3], [5]))

    def test_gte_lte_inclusive(self):
        self.assertTrue(evaluate_op("gte", [3], [3]))
        self.assertTrue(evaluate_op("lte", [3], [3]))

    def test_between_inclusive(self):
        self.assertTrue(evaluate_op("between", [1], [1, 10]))
        self.assertTrue(evaluate_op("between", [10], [1, 10]))
        self.assertFalse(evaluate_op("between", [11], [1, 10]))

    def test_bool_not_numeric(self):
        # True 不能当成 1 跟数字比大小
        self.assertFalse(evaluate_op("lte", [True], [5]))
        self.assertFalse(evaluate_op("gt", [False], [-1]))

    def test_str_numeric_not_comparable(self):
        self.assertFalse(evaluate_op("gt", ["5"], [3]))

    def test_prefix(self):
        self.assertTrue(evaluate_op("prefix", ["CHG-123"], ["CHG-"]))
        self.assertFalse(evaluate_op("prefix", ["INC-1"], ["CHG-"]))

    def test_prefix_with_glob(self):
        self.assertTrue(evaluate_op("prefix", ["deploy.prod.api"],
                                    ["deploy.*"]))

    def test_suffix(self):
        self.assertTrue(evaluate_op("suffix", ["a.csv"], [".csv"]))

    def test_contains_substring(self):
        self.assertTrue(evaluate_op("contains", ["rm -rf /"], ["rm -rf"]))
        self.assertFalse(evaluate_op("contains", ["ls"], ["rm"]))

    def test_contains_path_segment_glob(self):
        self.assertTrue(evaluate_op("contains", ["/work/a/b.csv"], ["*.csv"]))

    def test_contains_list_membership(self):
        self.assertTrue(evaluate_op("contains", [["a", "b"]], ["b"]))


class TestNegativeOps(unittest.TestCase):
    def test_ne(self):
        self.assertTrue(evaluate_op("ne", ["main"], ["prod"]))
        self.assertFalse(evaluate_op("ne", ["main"], ["main"]))

    def test_not_in(self):
        self.assertTrue(evaluate_op("not_in", ["guest"], ["admin", "ops"]))
        self.assertFalse(evaluate_op("not_in", ["admin"], ["admin", "ops"]))

    def test_ne_all_semantics(self):
        # 修复：多值属性中有一个等于就不满足 ne
        self.assertFalse(evaluate_op("ne", ["x", "y"], ["y"]))

    def test_not_in_all_semantics(self):
        # 修复：user+admin 对 admin 做 not_in 必须 False（不能因 user 而通过）
        self.assertFalse(evaluate_op("not_in", ["user", "admin"], ["admin"]))

    def test_empty_candidates_satisfy_negative(self):
        self.assertTrue(evaluate_op("ne", [], ["x"]))
        self.assertTrue(evaluate_op("not_in", [], ["x"]))

    def test_ne_wildcard(self):
        self.assertFalse(evaluate_op("ne", ["release/1"], ["release/*"]))
        self.assertTrue(evaluate_op("ne", ["feature/1"], ["release/*"]))


class TestExists(unittest.TestCase):
    def test_exists_true(self):
        self.assertTrue(evaluate_op("exists", ["x"], [True]))

    def test_exists_false_on_missing(self):
        self.assertTrue(evaluate_op("exists", [], [False]))

    def test_exists_true_on_missing(self):
        self.assertFalse(evaluate_op("exists", [], [True]))

    def test_exists_false_on_present(self):
        self.assertFalse(evaluate_op("exists", ["x"], [False]))

    def test_exists_no_values_defaults_true(self):
        self.assertTrue(evaluate_op("exists", ["x"], []))


class TestEdge(unittest.TestCase):
    def test_unknown_op_false(self):
        self.assertFalse(evaluate_op("nope", ["x"], ["x"]))

    def test_between_malformed(self):
        self.assertFalse(evaluate_op("between", [5], [1]))

    def test_empty_values_positive(self):
        self.assertFalse(evaluate_op("in", ["x"], []))
        self.assertFalse(evaluate_op("eq", ["x"], []))


if __name__ == "__main__":
    unittest.main()
