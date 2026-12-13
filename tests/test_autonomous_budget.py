import adkit


def test_autonomous_sessions_get_a_finite_default_budget():
    assert adkit.effective_max_steps(0, True) == 25
    assert adkit.effective_max_steps(None, True) == 25


def test_explicit_budget_is_preserved_and_manual_mode_remains_unlimited():
    assert adkit.effective_max_steps(7, True) == 7
    assert adkit.effective_max_steps(0, False) == 0
