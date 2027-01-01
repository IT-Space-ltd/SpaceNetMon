Feature: Connection detail inspection
  Connection details must preserve observed facts and must not invent measurements.

  Scenario: A named remote endpoint is preferred over technical state text
    Given a connection has a remote host name
    When the person inspects that connection
    Then the detail view uses the remote host name as the endpoint label

  Scenario: An unnamed connection falls back honestly
    Given a connection has no remote host name
    When the person inspects that connection
    Then the detail view uses the connection state as the endpoint label

  Scenario: Stored inspection facts survive without fabricated traffic measurements
    Given a connection was observed with service and name-resolution facts
    When the local history is inspected later
    Then the same connection facts are returned
    And the service and resolved name are still available
    And unmeasured traffic has no fabricated byte count
