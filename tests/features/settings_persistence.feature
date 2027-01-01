Feature: Settings persistence
  People expect local choices to survive restarting the application and invalid stored input to fail safely.

  Scenario: Assistant choices survive closing and reopening the local state
    Given the person changed assistant review and learning choices
    When the local state is closed and opened again
    Then those choices are still present

  Scenario: An unsupported sensitivity value falls back to the normal choice
    Given local state contains an unsupported assistant sensitivity value
    When the application reads that setting
    Then the normal sensitivity choice is used
    And assistant review remains available

  Scenario: A disabled finding group stays disabled
    Given the person turned off one kind of assistant finding
    When the local state is closed and opened again
    Then that kind of assistant finding is still turned off
