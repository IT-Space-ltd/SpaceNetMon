Feature: Scorecard review decisions
  Review choices must keep their promised scope and must not become hidden blocking rules.

  Scenario: Looks fine applies to a destination only until its promised expiry
    Given a destination was marked as looking fine for thirty days
    When the scorecard checks that destination before the expiry
    Then the destination is treated as looking fine
    When the scorecard checks that destination after the expiry
    Then the old mark no longer applies

  Scenario: A suspicious item decision takes precedence over broader marks
    Given an application or destination was marked as looking fine
    When the person marks one specific item as suspicious
    Then the specific suspicious decision is the one that applies

  Scenario: Watching a destination does not change its safety decision
    Given a destination has no review decision
    When the person chooses to watch that destination
    Then the destination appears in Favorites
    And no looks-fine or suspicious decision is created
