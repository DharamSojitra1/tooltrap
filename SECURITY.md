# Security policy

## Results about scanners

ToolTrap measures security scanners. Before results are published, the team behind each
scanner gets its numbers and the public samples it missed, at least 7 days earlier.
Mistakes in our setup that they report are fixed first, and their reply can be
linked next to the results. The dataset is not changed to improve a result.

If you maintain a tested scanner and think a result is wrong, please open an issue. The
exact versions and commands are in `docker/` and `src/tooltrap/scanners/`.

## The samples

The poisoned samples are test data. They contain no working payloads or real secrets, and
attack addresses use the reserved domain `example.invalid`. Do not connect them to an
agent that has access to real data, and do not run them against other people's systems.

## Problems in ToolTrap itself

Please open an issue. If details could put users at risk, leave them out and ask for a
private contact.
