slint::slint! {
    #[edition = "1.19"]
    import { Palette } from "std-widgets.slint";

    component MetaSpecimen inherits Text {
        in property <string> label;
        in property <length> specimen_font_size;
        text: root.label;
        color: #a3a3a3;
        font-size: root.specimen_font_size;
        wrap: word-wrap;
    }

    component ToggleSpecimen inherits Rectangle {
        in property <string> label;
        width: max(320px, toggle_text.preferred-width + 58px);
        height: 38px;
        border-radius: 8px;
        background: #2d343b;
        HorizontalLayout {
            padding-left: 8px;
            padding-right: 8px;
            spacing: 8px;
            Rectangle {
                width: 34px;
                height: 18px;
                y: 10px;
                border-radius: 9px;
                background: #82c6ff;
            }
            toggle_text := Text {
                text: root.label;
                color: #f4f4f4;
                font-size: 14px;
                vertical-alignment: center;
                horizontal-stretch: 1;
            }
        }
    }

    component SuggestedColumnSpecimen inherits Rectangle {
        width: 700px;
        height: 36px;
        background: #1f2937;
        border-radius: 6px;
        HorizontalLayout {
            padding-left: 10px;
            padding-right: 10px;
            spacing: 8px;
            Text { text: "EasyList"; width: 210px; color: #f4f4f4; font-size: 14px; vertical-alignment: center; overflow: elide; }
            Text { text: "Core"; width: 118px; color: #c6c6c6; font-size: 14px; vertical-alignment: center; overflow: elide; }
            Text { text: "GPL-3.0/CC-BY-SA"; width: 164px; color: #f4f4f4; font-size: 14px; vertical-alignment: center; overflow: elide; }
            Text { text: "Core advertising and tracker domains"; color: #87cefa; font-size: 14px; vertical-alignment: center; horizontal-stretch: 1; overflow: elide; }
        }
    }

    component SettingsSpacingPanel inherits Rectangle {
        width: 500px;
        background: #20252b;
        border-radius: 10px;
        VerticalLayout {
            alignment: start;
            padding-left: 11px;
            padding-right: 14px;
            padding-top: 11px;
            padding-bottom: 11px;
            spacing: 7px;
            Text { text: "Panel title"; color: #f4f4f4; font-size: 15px; font-weight: 700; }
            VerticalLayout {
                alignment: start;
                spacing: 5px;
                horizontal-stretch: 1;
                Text { text: "First explanatory sentence."; color: #ffd166; font-size: 14px; wrap: word-wrap; line-height-factor: 1.15; horizontal-stretch: 1; }
                Text { text: "Second explanatory sentence with enough words to demonstrate wrapping while preserving the right-side panel margin."; color: #87cefa; font-size: 14px; wrap: word-wrap; line-height-factor: 1.15; horizontal-stretch: 1; }
            }
        }
    }

    component SettingsSpacingCell inherits Rectangle {
        width: 500px;
        height: 140px;
        VerticalLayout {
            alignment: start;
            SettingsSpacingPanel {}
        }
    }

    export component Harness inherits Window {
        title: "UX03 layout harness";
        width: 1120px;
        height: 660px;
        background: #111820;
        init => {
            Palette.color-scheme = ColorScheme.dark;
        }

        Text { x: 32px; y: 12px; text: "validated/reference role"; color: #82c6ff; font-size: 13px; font-weight: 700; }
        Text { x: 560px; y: 12px; text: "UX03 fixed specimen"; color: #82c6ff; font-size: 13px; font-weight: 700; }

        // Ordinary secondary/meta role: the reference and the UX03 role are both 13px.
        MetaSpecimen { x: 32px; y: 44px; width: 460px; label: "Last review: pending — feedback is local-only"; specimen_font_size: 13px; }
        MetaSpecimen { x: 560px; y: 44px; width: 500px; label: "Last review: pending — feedback is local-only"; specimen_font_size: 13px; }

        // Per-card explanatory subtitle role stays at body size.
        MetaSpecimen { x: 32px; y: 84px; width: 460px; label: "Last review: pending — feedback is local-only"; specimen_font_size: 14px; }
        MetaSpecimen { x: 560px; y: 84px; width: 500px; label: "Last review: pending — feedback is local-only"; specimen_font_size: 14px; }

        // The previously clipped toggle label is rendered first as unconstrained reference text.
        Rectangle {
            x: 30px;
            y: 130px;
            width: 326px;
            height: 22px;
            background: #2d343b;
        }
        Text {
            x: 32px;
            y: 132px;
            text: "Notify when a row first needs review or worsens";
            color: #f4f4f4;
            font-size: 14px;
        }
        ToggleSpecimen {
            x: 32px;
            y: 172px;
            label: "Notify when a row first needs review or worsens";
        }

        // Licence text is first rendered unconstrained, then inside the widened 164px table role.
        Text {
            x: 32px;
            y: 252px;
            text: "GPL-3.0/CC-BY-SA";
            color: #f4f4f4;
            font-size: 14px;
        }
        SuggestedColumnSpecimen {
            x: 32px;
            y: 292px;
        }

        // Readable settings paragraph: wrapping must preserve a right margin inside its allotted width.
        Text {
            x: 560px;
            y: 132px;
            width: 500px;
            text: "Certificates are verified, DoH uses HTTP/2, and plaintext fallback is off unless explicitly enabled. The optional DNS-bypass protection above is a Linux firewall rule set that refuses external DNS while this resolver owns system DNS.";
            color: #f4f4f4;
            font-size: 14px;
            wrap: word-wrap;
            line-height-factor: 1.15;
            horizontal-stretch: 1;
        }

        // Side-by-side spacing panels use the selected validated Settings rhythm.
        SettingsSpacingCell { x: 560px; y: 360px; }
        SettingsSpacingCell { x: 560px; y: 510px; }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!(
        "UX03_SPACING panel_padding=11 panel_right_margin=14 panel_spacing=7 paragraph_spacing=5 column_gap=8 row_horizontal_padding=10 suggested_row_height=36 license_column=164 toggle_width_policy=max320/preferred+58 text_panel_height=auto assistant_meta=13 assistant_status=13 assistant_card_subtitle=14"
    );
    println!(
        "UX03_VALIDATED_REFERENCE connections_row_padding=10 scorecard_row_padding=10 table_gap=8 settings_panel_padding=11 settings_panel_spacing=7 ordinary_secondary=13 body=14"
    );

    use std::io::Write as _;
    std::io::stdout().flush()?;

    let harness = Harness::new()?;
    harness.run()?;
    Ok(())
}
