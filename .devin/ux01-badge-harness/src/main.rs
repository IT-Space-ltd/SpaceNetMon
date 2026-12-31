slint::slint! {
    #[edition = "1.19"]
    import { Palette } from "std-widgets.slint";
    import { AppButton } from "../../../crates/snm-app/src/controls.slint";
    import { ItSpaceTheme } from "../../../crates/snm-app/src/theme.slint";

    component ToolbarButton inherits AppButton {
    }

    component InterfaceSelector inherits Rectangle {
        width: 158px;
        height: 32px;
        border-radius: 8px;
        border-width: 1px;
        border-color: ItSpaceTheme.control-border;
        background: ItSpaceTheme.control;
        HorizontalLayout {
            padding-left: 9px;
            padding-right: 8px;
            spacing: 5px;
            Text {
                text: "All interfaces";
                color: ItSpaceTheme.foreground;
                font-size: 12px;
                font-weight: 700;
                vertical-alignment: center;
                horizontal-stretch: 1;
                overflow: elide;
            }
            Text { text: "▾"; color: ItSpaceTheme.foreground.transparentize(0.35); font-size: 11.5px; vertical-alignment: center; }
        }
    }

    component BadgeCase inherits Rectangle {
        in property <string> badge_text;
        out property <length> container_width: container.width;
        out property <length> button_width: assistant_review_button.width;
        out property <length> pill_x: badge_pill.x;
        out property <length> pill_y: badge_pill.y;
        out property <length> pill_width: badge_pill.width;
        out property <length> text_preferred_width: assistant_badge.preferred-width;
        out property <length> interface_x: toolbar_interface_button.x;
        out property <length> case_width: case_layout.width;
        height: 34px;

        case_layout := HorizontalLayout {
            width: parent.width;
            height: 34px;
            spacing: 7px;
            container := Rectangle {
                width: root.badge_text != "" ? badge_pill.x + badge_pill.width + 2px : assistant_review_button.width;
                height: 32px;
                background: transparent;
                assistant_review_button := ToolbarButton {
                    x: 0px;
                    y: 0px;
                    text: "Assistant";
                    prominent: false;
                }
                badge_pill := Rectangle {
                    visible: root.badge_text != "";
                    x: assistant_review_button.width - 5px;
                    y: -3px;
                    width: max(21px, assistant_badge.preferred-width + 14px);
                    height: 18px;
                    border-radius: 8px;
                    border-width: 1px;
                    border-color: ItSpaceTheme.surface-opaque;
                    background: ItSpaceTheme.danger;
                    assistant_badge := Text {
                        width: parent.width;
                        height: parent.height;
                        text: root.badge_text;
                        color: #ffffff;
                        font-size: 11px;
                        font-weight: 750;
                        horizontal-alignment: center;
                        vertical-alignment: center;
                    }
                }
            }
            toolbar_interface_button := InterfaceSelector {}
        }
    }

    component FixedBadgeCase inherits Rectangle {
        in property <string> badge_text;
        out property <length> container_width: assistant_container.width;
        out property <length> button_width: assistant_review_button.width;
        out property <length> pill_x: 0px;
        out property <length> pill_y: 0px;
        out property <length> pill_width: 0px;
        out property <length> text_preferred_width: 0px;
        out property <length> interface_x: toolbar_interface_button.x;
        out property <length> case_width: case_layout.width;
        height: 34px;

        case_layout := HorizontalLayout {
            width: parent.width;
            height: 34px;
            spacing: 7px;
            assistant_container := HorizontalLayout {
                spacing: 4px;
                height: 32px;
                horizontal-stretch: 0;
                assistant_review_button := ToolbarButton {
                    text: "Assistant";
                    prominent: false;
                }
                if root.badge_text != "": badge_slot := Rectangle {
                    width: badge_pill.width;
                    height: 32px;
                    init => {
                        root.pill_x = self.x;
                    }
                    changed x => {
                        root.pill_x = self.x;
                    }
                    badge_pill := Rectangle {
                        x: 0px;
                        y: 7px;
                        width: max(root.badge_text.character-count <= 1 ? 24px : root.badge_text.character-count == 2 ? 30px : root.badge_text.character-count == 3 ? 37px : 44px, assistant_badge.preferred-width + 18px);
                        height: 18px;
                        border-radius: 8px;
                        border-width: 1px;
                        border-color: ItSpaceTheme.surface-opaque;
                        background: ItSpaceTheme.danger;
                        init => {
                            root.pill_y = self.y;
                            root.pill_width = self.width;
                        }
                        changed width => {
                            root.pill_width = self.width;
                        }
                        assistant_badge := Text {
                            width: parent.width;
                            height: parent.height;
                            text: root.badge_text;
                            color: #ffffff;
                            font-size: 11px;
                            font-weight: 750;
                            horizontal-alignment: center;
                            vertical-alignment: center;
                            init => {
                                root.text_preferred_width = self.preferred-width;
                            }
                            changed preferred-width => {
                                root.text_preferred_width = self.preferred-width;
                            }
                        }
                    }
                }
            }
            toolbar_interface_button := InterfaceSelector {}
        }
    }

    export component Harness inherits Window {
        title: "UX01 badge harness";
        width: 780px;
        height: 330px;
        background: ItSpaceTheme.surface-opaque;

        in-out property <string> old1_text: "";
        in-out property <string> old2_text: "";
        in-out property <string> old3_text: "";
        in-out property <string> new1_text: "";
        in-out property <string> new2_text: "";
        in-out property <string> new3_text: "";

        out property <length> old1_container_width: old1.container_width;
        out property <length> old1_button_width: old1.button_width;
        out property <length> old1_pill_x: old1.pill_x;
        out property <length> old1_pill_width: old1.pill_width;
        out property <length> old1_text_width: old1.text_preferred_width;
        out property <length> old1_interface_x: old1.interface_x;
        out property <length> old2_container_width: old2.container_width;
        out property <length> old2_button_width: old2.button_width;
        out property <length> old2_pill_x: old2.pill_x;
        out property <length> old2_pill_width: old2.pill_width;
        out property <length> old2_text_width: old2.text_preferred_width;
        out property <length> old2_interface_x: old2.interface_x;
        out property <length> old3_container_width: old3.container_width;
        out property <length> old3_button_width: old3.button_width;
        out property <length> old3_pill_x: old3.pill_x;
        out property <length> old3_pill_width: old3.pill_width;
        out property <length> old3_text_width: old3.text_preferred_width;
        out property <length> old3_interface_x: old3.interface_x;
        out property <length> new1_container_width: new1.container_width;
        out property <length> new1_button_width: new1.button_width;
        out property <length> new1_pill_x: new1.pill_x;
        out property <length> new1_pill_width: new1.pill_width;
        out property <length> new1_text_width: new1.text_preferred_width;
        out property <length> new1_interface_x: new1.interface_x;
        out property <length> new2_container_width: new2.container_width;
        out property <length> new2_button_width: new2.button_width;
        out property <length> new2_pill_x: new2.pill_x;
        out property <length> new2_pill_width: new2.pill_width;
        out property <length> new2_text_width: new2.text_preferred_width;
        out property <length> new2_interface_x: new2.interface_x;
        out property <length> new3_container_width: new3.container_width;
        out property <length> new3_button_width: new3.button_width;
        out property <length> new3_pill_x: new3.pill_x;
        out property <length> new3_pill_width: new3.pill_width;
        out property <length> new3_text_width: new3.text_preferred_width;
        out property <length> new3_interface_x: new3.interface_x;

        init => {
            Palette.color-scheme = ColorScheme.dark;
        }

        VerticalLayout {
            padding: 10px;
            spacing: 7px;
            Text { text: "current overlapping layout (2.0.2 expression)"; color: ItSpaceTheme.foreground; font-size: 13px; font-weight: 700; }
            old1 := BadgeCase { badge_text: root.old1_text; }
            old2 := BadgeCase { badge_text: root.old2_text; }
            old3 := BadgeCase { badge_text: root.old3_text; }
            Rectangle { height: 8px; }
            Text { text: "candidate non-overlapping layout"; color: ItSpaceTheme.foreground; font-size: 13px; font-weight: 700; }
            new1 := FixedBadgeCase { badge_text: root.new1_text; }
            new2 := FixedBadgeCase { badge_text: root.new2_text; }
            new3 := FixedBadgeCase { badge_text: root.new3_text; }
        }
    }
}

fn print_geometry(prefix: &str, harness: &Harness) {
    for (name, values) in [
        (
            "old1",
            (
                harness.get_old1_container_width(),
                harness.get_old1_button_width(),
                harness.get_old1_pill_x(),
                harness.get_old1_pill_width(),
                harness.get_old1_text_width(),
                harness.get_old1_interface_x(),
            ),
        ),
        (
            "old2",
            (
                harness.get_old2_container_width(),
                harness.get_old2_button_width(),
                harness.get_old2_pill_x(),
                harness.get_old2_pill_width(),
                harness.get_old2_text_width(),
                harness.get_old2_interface_x(),
            ),
        ),
        (
            "old3",
            (
                harness.get_old3_container_width(),
                harness.get_old3_button_width(),
                harness.get_old3_pill_x(),
                harness.get_old3_pill_width(),
                harness.get_old3_text_width(),
                harness.get_old3_interface_x(),
            ),
        ),
        (
            "new1",
            (
                harness.get_new1_container_width(),
                harness.get_new1_button_width(),
                harness.get_new1_pill_x(),
                harness.get_new1_pill_width(),
                harness.get_new1_text_width(),
                harness.get_new1_interface_x(),
            ),
        ),
        (
            "new2",
            (
                harness.get_new2_container_width(),
                harness.get_new2_button_width(),
                harness.get_new2_pill_x(),
                harness.get_new2_pill_width(),
                harness.get_new2_text_width(),
                harness.get_new2_interface_x(),
            ),
        ),
        (
            "new3",
            (
                harness.get_new3_container_width(),
                harness.get_new3_button_width(),
                harness.get_new3_pill_x(),
                harness.get_new3_pill_width(),
                harness.get_new3_text_width(),
                harness.get_new3_interface_x(),
            ),
        ),
    ] {
        println!(
            "{prefix}GEOMETRY {name} container={:.3} button={:.3} pill_x={:.3} pill_width={:.3} text_preferred={:.3} interface_x={:.3} pill_right={:.3} clearance={:.3}",
            values.0,
            values.1,
            values.2,
            values.3,
            values.4,
            values.5,
            values.2 + values.3,
            values.5 - (values.2 + values.3),
        );
    }
}

fn main() {
    let harness = Harness::new().expect("harness component");
    slint::Timer::single_shot(std::time::Duration::from_millis(500), {
        let harness = harness.clone_strong();
        move || {
            harness.set_old1_text("7".into());
            harness.set_old2_text("7".into());
            harness.set_old3_text("7".into());
            harness.set_new1_text("7".into());
            harness.set_new2_text("7".into());
            harness.set_new3_text("7".into());
        }
    });
    slint::Timer::single_shot(std::time::Duration::from_millis(900), {
        let harness = harness.clone_strong();
        move || {
            harness.set_old2_text("42".into());
            harness.set_old3_text("200".into());
            harness.set_new2_text("42".into());
            harness.set_new3_text("200".into());
        }
    });
    slint::Timer::single_shot(std::time::Duration::from_millis(100), {
        let harness = harness.clone_strong();
        move || {
            print_geometry("INITIAL_", &harness);
        }
    });
    slint::Timer::single_shot(std::time::Duration::from_millis(1500), {
        let harness = harness.clone_strong();
        move || {
            print_geometry("", &harness);
        }
    });
    harness.run().expect("run harness");
}
