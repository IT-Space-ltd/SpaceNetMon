Feature: Assistant review cards
  Review cards must keep a stable identity and respect the person's dismissal choice.

  Scenario: The same condition keeps the same review card identity
    Given the same local condition is present in two reviews
    When the assistant finishes both reviews
    Then the matching card has the same identity both times

  Scenario: Dismissing a card hides it while the same condition remains
    Given a review card is visible for a local condition
    When the person dismisses that card for the item
    And the assistant reviews the same condition again
    Then the card is hidden
    And the review records that it was dismissed

  Scenario: A one-time dismissal applies only to the current occurrence
    Given a review card was dismissed once for a local condition
    When the condition disappears and later appears again
    Then the card is visible again
