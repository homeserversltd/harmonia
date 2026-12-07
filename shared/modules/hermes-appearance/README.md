# Hermes appearance

Harmonia offers the `homeserver-llc` skin for an existing Hermes home. Review the offer and run the displayed `harmonia interactable run <offered-id>` command to adopt it. Adoption backs up the changed configuration, adds the skin, and selects it only in the homes named by the offer.

Discovery does not change settings and skips homes without a usable Hermes runtime. Invalid runtime metadata is reported rather than guessed. Later skin choices are left alone, and homes that have already adopted the skin are not offered it again.
