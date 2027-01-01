Feature: Catalog lookup and display names
  Offline catalog information should name known software honestly without inventing answers.

  Scenario: A known program is shown by its familiar display name
    Given the offline catalog is available
    When the person inspects a known program
    Then the catalog provides the familiar display name for that program

  Scenario: The most specific domain explanation wins
    Given the offline catalog is available
    When the person inspects a known service address and one of its subaddresses
    Then both are explained by the same specific service entry

  Scenario: An unknown destination is not given a made-up name
    Given the offline catalog is available
    When the person inspects a destination absent from the catalog
    Then the catalog reports no match
