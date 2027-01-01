Feature: Firewall prompt decisions
  People answering a firewall prompt need the promised allow or deny choice
  to become only the kind of policy they selected.

  Scenario: A one-time allow decision remains temporary
    Given a prompted outbound connection from a known program
    When the person allows it one time
    Then no durable firewall rule is created

  Scenario: A permanent allow decision becomes a scoped allow rule
    Given a prompted outbound connection from a known program
    When the person permanently allows the whole domain on this port
    Then an outbound allow rule keeps the observed program identity
    And the rule is scoped to the domain and port

  Scenario: A permanent deny decision becomes a scoped deny rule
    Given a prompted outbound connection from a known program
    When the person permanently denies this host on any port
    Then an outbound block rule keeps the observed program identity
    And the rule is scoped to the host rather than a port

  Scenario: An answer for a prompt that is no longer waiting is rejected
    Given no firewall prompt is waiting
    When an allow answer arrives for an unknown prompt
    Then the answer is rejected
    And no firewall rule is created
