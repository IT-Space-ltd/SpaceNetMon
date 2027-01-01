Feature: Ad blocking decisions
  DNS filtering must apply block and exception rules in an order the person can understand.

  Scenario: A blocked name also covers its subaddresses
    Given a blocking list contains a domain
    When a device asks about a subaddress of that domain
    Then the answer is blocked
    And the responsible list entry is identified

  Scenario: A personal exception wins over a blocking subscription entry
    Given a blocking subscription contains a domain
    And the person explicitly allows the same domain
    When a device asks about that domain
    Then the request is allowed as a personal exception

  Scenario: Pausing ad blocking does not pause threat protection
    Given ad blocking and threat protection both list different domains
    When the person pauses ad blocking
    Then the ordinary blocked domain is forwarded
    And the threat domain remains blocked
