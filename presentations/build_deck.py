"""
DATES of Spade -- Executive Presentation Generator
===================================================
Design system constants and helper functions for building
a 19-slide dark-themed investor / executive deck.

Usage:
    python presentations/build_deck.py
"""

import os

from pptx import Presentation
from pptx.util import Inches, Pt, Emu
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.enum.shapes import MSO_SHAPE
from pptx.dml.color import RGBColor

# ---------------------------------------------------------------------------
# Design System Constants
# ---------------------------------------------------------------------------

BG_DARK = RGBColor(0x12, 0x1A, 0x2E)           # Deep navy background
BG_SECTION = RGBColor(0x1A, 0x25, 0x3D)         # Slightly lighter for variety
ACCENT_TEAL = RGBColor(0x00, 0xD4, 0xAA)        # Teal accent
ACCENT_RED = RGBColor(0xE8, 0x4D, 0x4D)         # Red for urgency / warnings
ACCENT_GREEN = RGBColor(0x4E, 0xC9, 0x7F)       # Green for solutions / DATES
ACCENT_GOLD = RGBColor(0xFF, 0xD7, 0x00)        # Gold for card wordplay
TEXT_WHITE = RGBColor(0xFF, 0xFF, 0xFF)          # Primary text
TEXT_LIGHT = RGBColor(0xB0, 0xBC, 0xD0)         # Secondary text
TEXT_DIM = RGBColor(0x6B, 0x7B, 0x8D)           # Tertiary / footer text
TABLE_HEADER = RGBColor(0x1F, 0x3C, 0x70)       # Table header background
TABLE_ROW_ALT = RGBColor(0x16, 0x20, 0x35)      # Alternating row background

FONT_MAIN = "Calibri"
SLIDE_W = Inches(13.333)
SLIDE_H = Inches(7.5)

# ---------------------------------------------------------------------------
# Helper Functions
# ---------------------------------------------------------------------------


def _blank(prs):
    """Add a blank slide (layout index 6) and return the slide object."""
    layout = prs.slide_layouts[6]
    return prs.slides.add_slide(layout)


def set_bg(slide, color=BG_DARK):
    """Set a solid background color on *slide*."""
    bg = slide.background
    fill = bg.fill
    fill.solid()
    fill.fore_color.rgb = color


def add_text(
    slide,
    text,
    left,
    top,
    width,
    height,
    size=Pt(18),
    color=TEXT_WHITE,
    bold=False,
    italic=False,
    align=PP_ALIGN.LEFT,
    font=FONT_MAIN,
    anchor=MSO_ANCHOR.TOP,
):
    """Add a styled text box and return the shape."""
    txBox = slide.shapes.add_textbox(left, top, width, height)
    tf = txBox.text_frame
    tf.word_wrap = True
    tf.auto_size = None
    tf.paragraphs[0].alignment = align

    # Vertical anchor
    txBox.text_frame._txBody.bodyPr.set("anchor", {
        MSO_ANCHOR.TOP: "t",
        MSO_ANCHOR.MIDDLE: "ctr",
        MSO_ANCHOR.BOTTOM: "b",
    }.get(anchor, "t"))

    run = tf.paragraphs[0].add_run()
    run.text = text
    run.font.size = size
    run.font.color.rgb = color
    run.font.bold = bold
    run.font.italic = italic
    run.font.name = font

    return txBox


def add_bullets(
    slide,
    items,
    left,
    top,
    width,
    size=Pt(18),
    color=TEXT_WHITE,
    spacing=Pt(10),
    dash_color=None,
):
    """Add an em-dash-prefixed bulleted list.

    Each element of *items* is either a plain string or a tuple of
    ``(text, color)`` to override the default text colour for that item.

    Returns the text-box shape.
    """
    if dash_color is None:
        dash_color = ACCENT_TEAL

    # Estimate height: one line per item plus spacing between them
    line_height = size + spacing
    height = int(line_height * len(items)) + int(spacing)

    txBox = slide.shapes.add_textbox(left, top, width, height)
    tf = txBox.text_frame
    tf.word_wrap = True
    tf.auto_size = None

    for idx, item in enumerate(items):
        if isinstance(item, tuple):
            item_text, item_color = item
        else:
            item_text, item_color = item, color

        para = tf.paragraphs[0] if idx == 0 else tf.add_paragraph()
        para.space_after = spacing
        para.alignment = PP_ALIGN.LEFT

        # Em-dash prefix
        dash_run = para.add_run()
        dash_run.text = "\u2014 "
        dash_run.font.size = size
        dash_run.font.color.rgb = dash_color
        dash_run.font.name = FONT_MAIN
        dash_run.font.bold = False

        # Item text
        text_run = para.add_run()
        text_run.text = item_text
        text_run.font.size = size
        text_run.font.color.rgb = item_color
        text_run.font.name = FONT_MAIN
        text_run.font.bold = False

    return txBox


def add_accent_line(slide, top, color=ACCENT_TEAL, left=Inches(1), width=Inches(11.333)):
    """Draw a thin horizontal accent line (3 pt tall rectangle, no border)."""
    height = Pt(3)
    shape = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, left, top, width, height)
    shape.fill.solid()
    shape.fill.fore_color.rgb = color
    shape.line.fill.background()  # no border
    return shape


def add_footer(slide, text="DATES  |  Portfolio Demo"):
    """Add right-aligned footer text near the bottom of the slide."""
    add_text(
        slide,
        text,
        left=Inches(1),
        top=Inches(7.0),
        width=Inches(11.333),
        height=Inches(0.35),
        size=Pt(10),
        color=TEXT_DIM,
        align=PP_ALIGN.RIGHT,
    )


def add_notes(slide, text):
    """Add speaker notes to *slide*."""
    notes_slide = slide.notes_slide
    notes_slide.notes_text_frame.text = text


def add_placeholder(slide, label, left, top, width, height):
    """Add a rounded-rectangle screenshot placeholder.

    Dark fill with a teal border and centered italic hint text.
    Returns the shape.
    """
    shape = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, left, top, width, height)

    # Dark fill
    shape.fill.solid()
    shape.fill.fore_color.rgb = RGBColor(0x20, 0x2C, 0x45)

    # Teal border (1 pt)
    shape.line.color.rgb = ACCENT_TEAL
    shape.line.width = Pt(1)

    # Centered italic dim text
    tf = shape.text_frame
    tf.word_wrap = True
    tf.auto_size = None
    tf.paragraphs[0].alignment = PP_ALIGN.CENTER

    # Vertical anchor = middle
    tf._txBody.bodyPr.set("anchor", "ctr")

    run = tf.paragraphs[0].add_run()
    run.text = f"[ {label} ]"
    run.font.size = Pt(14)
    run.font.color.rgb = TEXT_DIM
    run.font.italic = True
    run.font.name = FONT_MAIN

    return shape


# ---------------------------------------------------------------------------
# Slide Builders — THE PROBLEM (slides 1-4)
# ---------------------------------------------------------------------------


def slide_01_title(prs):
    """Slide 1: Title slide — DATES of SPADE."""
    slide = _blank(prs)
    set_bg(slide)

    # Title
    add_text(
        slide,
        "DATES of SPADE",
        left=Inches(1),
        top=Inches(2.0),
        width=Inches(11.333),
        height=Inches(1.0),
        size=Pt(60),
        color=TEXT_WHITE,
        bold=True,
        align=PP_ALIGN.CENTER,
    )

    # Teal accent line
    add_accent_line(slide, top=Inches(3.6))

    # Subtitle
    add_text(
        slide,
        "Ekko Variable Agentic Architecture",
        left=Inches(1),
        top=Inches(3.9),
        width=Inches(11.333),
        height=Inches(0.6),
        size=Pt(28),
        color=TEXT_LIGHT,
        italic=True,
        align=PP_ALIGN.CENTER,
    )

    # Footer text
    add_text(
        slide,
        "Jay Lane   |   DATES Portfolio",
        left=Inches(1),
        top=Inches(5.2),
        width=Inches(11.333),
        height=Inches(0.4),
        size=Pt(16),
        color=TEXT_DIM,
        align=PP_ALIGN.CENTER,
    )

    add_notes(
        slide,
        "TIMING: ~30 seconds.\n"
        "Introduce yourself. Set the stage: this presentation is about a "
        "platform you\u2019ve built to solve a critical operational gap in an MDR SOC.\n"
        "Don\u2019t explain the acronyms yet \u2014 let curiosity build.",
    )


def slide_02_scale_problem(prs):
    """Slide 2: The scale problem — 2 analysts, 1000+ endpoints."""
    slide = _blank(prs)
    set_bg(slide)

    # Header
    add_text(
        slide,
        "The Hand We\u2019ve Been Dealt",
        left=Inches(1),
        top=Inches(0.6),
        width=Inches(11.333),
        height=Inches(0.7),
        size=Pt(40),
        color=TEXT_WHITE,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    # Accent line (short, under header only)
    add_accent_line(slide, top=Inches(1.5), left=Inches(1), width=Inches(4))

    # Hero stat
    add_text(
        slide,
        "2 analysts.  1,000+ endpoints.  80+ tickets/month.",
        left=Inches(1),
        top=Inches(2.0),
        width=Inches(11.333),
        height=Inches(0.7),
        size=Pt(36),
        color=ACCENT_TEAL,
        bold=True,
        align=PP_ALIGN.CENTER,
    )

    # Sub-line
    add_text(
        slide,
        "Plus cloud and on-prem infrastructure.",
        left=Inches(1),
        top=Inches(2.9),
        width=Inches(11.333),
        height=Inches(0.5),
        size=Pt(24),
        color=TEXT_LIGHT,
        align=PP_ALIGN.CENTER,
    )

    # Three bullets
    add_bullets(
        slide,
        [
            "Only Highs and Criticals get human eyes",
            "Lows and Mediums receive limited attention \u2014 the team simply doesn\u2019t have the bandwidth",
            "Every ignored alert is a chance for attackers to spread, steal data, or create compliance failures",
        ],
        left=Inches(1),
        top=Inches(4.0),
        width=Inches(11.333),
        size=Pt(20),
    )

    add_footer(slide)

    add_notes(
        slide,
        "TIMING: ~1.5 minutes.\n"
        "Pause after the hero stat. Let the numbers sink in. 2 people. 1000+ machines.\n"
        "Emphasize: lows and mediums aren\u2019t being deprioritized by choice \u2014 "
        "there simply isn\u2019t enough bandwidth. That\u2019s a capacity challenge, "
        "not a reflection on any tool or team member.",
    )


def slide_03_better_together(prs):
    """Slide 3: Defendify + DATES — complementary framing."""
    slide = _blank(prs)
    set_bg(slide)

    # Header
    add_text(
        slide,
        "Defendify + DATES: Better Together",
        left=Inches(1),
        top=Inches(0.6),
        width=Inches(11.333),
        height=Inches(0.7),
        size=Pt(36),
        color=TEXT_WHITE,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    # TEAL accent line
    add_accent_line(slide, top=Inches(1.5), left=Inches(1), width=Inches(4))

    # Left column header: "Defendify Handles"
    add_text(
        slide,
        "Defendify Handles",
        left=Inches(1),
        top=Inches(2.0),
        width=Inches(5),
        height=Inches(0.4),
        size=Pt(20),
        color=ACCENT_TEAL,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    # Left column bullets
    add_bullets(
        slide,
        [
            ("Monitors every company device for threats", TEXT_LIGHT),
            ("Creates and categorizes security alerts", TEXT_LIGHT),
            ("Round-the-clock monitoring", TEXT_LIGHT),
            ("Compliance standards and policy enforcement", TEXT_LIGHT),
        ],
        left=Inches(1),
        top=Inches(2.6),
        width=Inches(5),
        size=Pt(16),
        color=TEXT_LIGHT,
        dash_color=ACCENT_TEAL,
    )

    # Right column header: "DATES Adds"
    add_text(
        slide,
        "DATES Adds",
        left=Inches(7),
        top=Inches(2.0),
        width=Inches(5),
        height=Inches(0.4),
        size=Pt(20),
        color=ACCENT_GREEN,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    # Right column bullets
    add_bullets(
        slide,
        [
            ("Automatic threat investigation across multiple intelligence sources", TEXT_WHITE),
            ("AI verdict with a confidence score \u2014 you know how much to trust it", TEXT_WHITE),
            ("Step-by-step response playbooks tailored to each incident type", TEXT_WHITE),
            ("Executive dashboards, full audit trail, and ROI tracking", TEXT_WHITE),
        ],
        left=Inches(7),
        top=Inches(2.6),
        width=Inches(5),
        size=Pt(16),
        color=TEXT_WHITE,
        dash_color=ACCENT_GREEN,
    )

    # Closing line
    add_text(
        slide,
        "Defendify detects. DATES investigates, decides, and acts.",
        left=Inches(1),
        top=Inches(5.8),
        width=Inches(11.333),
        height=Inches(0.5),
        size=Pt(22),
        color=TEXT_LIGHT,
        italic=True,
        align=PP_ALIGN.CENTER,
    )

    add_footer(slide)

    add_notes(
        slide,
        "TIMING: ~1.5 minutes.\n"
        "Frame this as complementary. Defendify does the detection layer "
        "well \u2014 that\u2019s its strength. The opportunity is everything AFTER "
        "detection \u2014 research, triage, escalation, visibility. That\u2019s "
        "where DATES picks up and adds value.\n"
        "Acknowledge what Defendify does, then show the natural next step "
        "DATES provides.",
    )


def slide_04_operational_gap(prs):
    """Slide 4: The gap between alert and action."""
    slide = _blank(prs)
    set_bg(slide)

    # Header
    add_text(
        slide,
        "The Gap Between Alert and Action",
        left=Inches(1),
        top=Inches(0.6),
        width=Inches(11.333),
        height=Inches(0.7),
        size=Pt(40),
        color=TEXT_WHITE,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    # TEAL accent line
    add_accent_line(slide, top=Inches(1.5), left=Inches(1), width=Inches(4))

    # Four bullets with TEAL dashes
    add_bullets(
        slide,
        [
            "~22 minutes of manual work per ticket just to triage \u2014 threat lookups, cross-referencing known bad actors, making a verdict, writing it all up \u2014 before remediation even begins",
            "At current volume, full triage alone requires ~7 analyst-hours/week \u2014 before any remediation even starts",
            "Lows and Mediums receive less attention \u2014 not because they\u2019re unimportant, but because bandwidth is finite",
            "Every alert that doesn\u2019t get a full review is a gap in our security posture",
        ],
        left=Inches(1),
        top=Inches(2.2),
        width=Inches(11.333),
        size=Pt(22),
        dash_color=ACCENT_TEAL,
    )

    # Closing card wordplay
    add_text(
        slide,
        "~50 tickets/month get no investigation at all. That\u2019s not a risk we\u2019re accepting \u2014 it\u2019s a risk we can\u2019t see.",
        left=Inches(1),
        top=Inches(5.5),
        width=Inches(11.333),
        height=Inches(0.6),
        size=Pt(28),
        color=ACCENT_GOLD,
        bold=True,
        align=PP_ALIGN.CENTER,
    )

    add_footer(slide)

    add_notes(
        slide,
        "TIMING: ~1.5 minutes.\n"
        "This is about capacity, not blame. Defendify does its job well \u2014 "
        "it generates thorough alerts. The challenge is what happens next: "
        "the research, triage, and follow-up that each alert requires.\n"
        "The 22-minute figure is just triage \u2014 research, verdict, write-up. "
        "Remediation is on top of that. ~7 hours/week is based on ~20 "
        "tickets/week at 22 min each, and that\u2019s before anyone lifts a "
        "finger to actually fix anything.\n"
        "Pause on the closing line \u2014 let it land.",
    )


# ---------------------------------------------------------------------------
# Slide Builders — THE SOLUTION (slides 5-14)
# ---------------------------------------------------------------------------


def slide_05_introducing_dates(prs):
    """Slide 5: Introducing DATES — merged intro slide."""
    slide = _blank(prs)
    set_bg(slide)

    # Header
    add_text(
        slide,
        "Introducing DATES",
        left=Inches(1),
        top=Inches(0.6),
        width=Inches(11.333),
        height=Inches(0.7),
        size=Pt(40),
        color=TEXT_WHITE,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    # Full name
    add_text(
        slide,
        "Defendify Automated Triage, Escalation & Suppression",
        left=Inches(1),
        top=Inches(1.3),
        width=Inches(11.333),
        height=Inches(0.5),
        size=Pt(22),
        color=ACCENT_TEAL,
        italic=True,
        align=PP_ALIGN.LEFT,
    )

    # Teal accent line
    add_accent_line(slide, top=Inches(1.9), left=Inches(1), width=Inches(4))

    # Tagline
    add_text(
        slide,
        "An AI-powered Tier 1 analyst that works alongside your security team.",
        left=Inches(1),
        top=Inches(2.2),
        width=Inches(11.333),
        height=Inches(0.5),
        size=Pt(20),
        color=TEXT_LIGHT,
        align=PP_ALIGN.LEFT,
    )

    # Five capability bullets
    add_bullets(
        slide,
        [
            "Automated threat research \u2014 checks malware databases, threat intelligence feeds, attack pattern libraries, and device health",
            "Intelligent triage \u2014 rates the severity, selects the right response playbook, decides who needs to know, and scores its own confidence",
            "Automated escalation \u2014 if nobody responds in 15 minutes, the next person up gets notified automatically",
            "Full audit trail \u2014 every decision logged for compliance",
            "Executive dashboards \u2014 real-time performance metrics, cost savings tracking, and weekly summary emails",
        ],
        left=Inches(1),
        top=Inches(3.0),
        width=Inches(11.333),
        size=Pt(18),
    )

    # Key line
    add_text(
        slide,
        "22 minutes \u2192 60 seconds.  Every ticket.  Every severity.  "
        "No exceptions.",
        left=Inches(1),
        top=Inches(6.0),
        width=Inches(11.333),
        height=Inches(0.6),
        size=Pt(20),
        color=ACCENT_GREEN,
        bold=True,
        align=PP_ALIGN.CENTER,
    )

    add_footer(slide)

    add_notes(
        slide,
        "TIMING: ~1.5 minutes.\n"
        "DATES stands for Defendify Automated Triage, Escalation & Suppression. "
        "It\u2019s an AI system built to extend Defendify\u2019s capabilities into the "
        "investigation and triage phases.\n"
        "Walk through capabilities briefly then land the closing line hard: "
        "22 minutes becomes 60 seconds. Every ticket. Every severity. No exceptions.\n"
        "Let those four short sentences sit. Don\u2019t elaborate \u2014 the math speaks for itself.",
    )


def slide_05b_before_dates(prs):
    """Slide 5b: Before DATES — the manual triage workflow."""
    slide = _blank(prs)
    set_bg(slide)

    # Header
    add_text(
        slide,
        "Before DATES: The Manual Workflow",
        left=Inches(1),
        top=Inches(0.5),
        width=Inches(11.333),
        height=Inches(0.7),
        size=Pt(36),
        color=TEXT_WHITE,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    # Subtitle
    add_text(
        slide,
        "What it takes to triage a single ticket today",
        left=Inches(1),
        top=Inches(1.15),
        width=Inches(11.333),
        height=Inches(0.4),
        size=Pt(18),
        color=TEXT_LIGHT,
        italic=True,
        align=PP_ALIGN.LEFT,
    )

    # Accent line
    add_accent_line(slide, top=Inches(1.65), left=Inches(1), width=Inches(4))

    # --- 8 workflow steps as numbered boxes in two rows ---
    steps = [
        # Row 1
        ("1", "Ticket\narrives", "Analyst sees the alert\nin the queue", Inches(0.4)),
        ("2", "Read &\ninterpret", "Manually read the details,\nfigure out what\u2019s relevant", Inches(3.4)),
        ("3", "Search threat\ndatabases", "VirusTotal, MITRE ATT&CK,\nthreat feeds \u2014 one by one", Inches(6.4)),
        ("4", "Check device\nhealth", "Log into Endpoint Central,\nlook up the machine", Inches(9.4)),
        # Row 2
        ("5", "Check for\nrelated alerts", "Log into CrowdStrike,\nsearch for connections", Inches(0.4)),
        ("6", "Compile\nfindings", "Mentally piece together\neverything found so far", Inches(3.4)),
        ("7", "Make the\ncall", "Assign severity, decide\nescalation \u2014 gut + experience", Inches(6.4)),
        ("8", "Write it up\n& escalate", "Document the verdict,\nemail/Teams the right person", Inches(9.4)),
    ]

    box_w = Inches(2.7)
    box_h = Inches(1.8)
    rows_y = [Inches(2.1), Inches(4.3)]

    for i, (num, title, desc, x) in enumerate(steps):
        y = rows_y[0] if i < 4 else rows_y[1]

        box = slide.shapes.add_shape(
            MSO_SHAPE.ROUNDED_RECTANGLE, x, y, box_w, box_h,
        )
        box.fill.solid()
        box.fill.fore_color.rgb = BG_SECTION
        box.line.color.rgb = TEXT_DIM
        box.line.width = Pt(1)

        tf = box.text_frame
        tf.word_wrap = True
        tf.auto_size = None

        # Step number
        p_num = tf.paragraphs[0]
        p_num.alignment = PP_ALIGN.LEFT
        p_num.space_after = Pt(2)
        run_n = p_num.add_run()
        run_n.text = num
        run_n.font.size = Pt(24)
        run_n.font.color.rgb = TEXT_DIM
        run_n.font.bold = True
        run_n.font.name = FONT_MAIN

        # Title
        p_title = tf.add_paragraph()
        p_title.alignment = PP_ALIGN.LEFT
        p_title.space_after = Pt(4)
        run_t = p_title.add_run()
        run_t.text = title
        run_t.font.size = Pt(14)
        run_t.font.color.rgb = TEXT_WHITE
        run_t.font.bold = True
        run_t.font.name = FONT_MAIN

        # Description
        p_desc = tf.add_paragraph()
        p_desc.alignment = PP_ALIGN.LEFT
        run_d = p_desc.add_run()
        run_d.text = desc
        run_d.font.size = Pt(11)
        run_d.font.color.rgb = TEXT_DIM
        run_d.font.name = FONT_MAIN

    # Bottom line — the cost
    add_text(
        slide,
        "~22 minutes per ticket.  Manual.  Repetitive.  "
        "And that\u2019s just triage \u2014 remediation hasn\u2019t started.",
        left=Inches(1),
        top=Inches(6.4),
        width=Inches(11.333),
        height=Inches(0.6),
        size=Pt(18),
        color=ACCENT_GOLD,
        bold=True,
        align=PP_ALIGN.CENTER,
    )

    add_footer(slide)

    add_notes(
        slide,
        "TIMING: ~1.5 minutes.\n"
        "Walk through the 8 steps slowly. Every one of these is manual, "
        "repetitive, and error-prone. An analyst does this dozens of times "
        "a week \u2014 for the tickets they can get to.\n"
        "Key emphasis: steps 2\u20136 are pure research grunt work. "
        "The analyst\u2019s real value is in step 7 \u2014 the judgment call. "
        "But they spend 80% of their time just getting to that point.\n"
        "Land the closing line: this is JUST triage. The actual fix "
        "hasn\u2019t even started yet.",
    )


def slide_05c_after_dates(prs):
    """Slide 5c: With DATES — the streamlined analyst workflow."""
    slide = _blank(prs)
    set_bg(slide)

    # Header
    add_text(
        slide,
        "With DATES: The Analyst Workflow",
        left=Inches(1),
        top=Inches(0.5),
        width=Inches(11.333),
        height=Inches(0.7),
        size=Pt(36),
        color=TEXT_WHITE,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    # Subtitle
    add_text(
        slide,
        "Same ticket. Fundamentally different experience.",
        left=Inches(1),
        top=Inches(1.15),
        width=Inches(11.333),
        height=Inches(0.4),
        size=Pt(18),
        color=TEXT_LIGHT,
        italic=True,
        align=PP_ALIGN.LEFT,
    )

    # Accent line
    add_accent_line(slide, top=Inches(1.65), left=Inches(1), width=Inches(4),
                    color=ACCENT_GREEN)

    # --- Left side: what DATES does (automated, green border) ---
    auto_label = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE,
        Inches(0.4), Inches(2.1), Inches(2.0), Inches(0.5),
    )
    auto_label.fill.solid()
    auto_label.fill.fore_color.rgb = RGBColor(0x14, 0x2E, 0x1E)
    auto_label.line.color.rgb = ACCENT_GREEN
    auto_label.line.width = Pt(1)
    tf_al = auto_label.text_frame
    tf_al.word_wrap = True
    tf_al._txBody.bodyPr.set("anchor", "ctr")
    p_al = tf_al.paragraphs[0]
    p_al.alignment = PP_ALIGN.CENTER
    run_al = p_al.add_run()
    run_al.text = "DATES (automatic)"
    run_al.font.size = Pt(13)
    run_al.font.color.rgb = ACCENT_GREEN
    run_al.font.bold = True
    run_al.font.name = FONT_MAIN

    auto_steps = [
        ("1", "Ticket arrives",
         "DATES picks it up instantly \u2014\nno queue, no waiting"),
        ("2", "AI reads & extracts",
         "Threat indicators identified\nautomatically in seconds"),
        ("3", "Full investigation",
         "All sources queried in parallel \u2014\nVirusTotal, CrowdStrike, Endpoint\nCentral, threat feeds"),
        ("4", "AI verdict + confidence",
         "Severity, playbook, escalation tier,\nand a confidence score \u2014 all in\nunder 60 seconds"),
    ]

    auto_box_w = Inches(5.6)
    auto_box_h = Inches(0.85)
    auto_x = Inches(0.4)

    for i, (num, title, desc) in enumerate(auto_steps):
        y = Inches(2.75) + Inches(i * 0.95)

        box = slide.shapes.add_shape(
            MSO_SHAPE.ROUNDED_RECTANGLE, auto_x, y, auto_box_w, auto_box_h,
        )
        box.fill.solid()
        box.fill.fore_color.rgb = RGBColor(0x14, 0x2E, 0x1E)
        box.line.color.rgb = ACCENT_GREEN
        box.line.width = Pt(1)

        tf = box.text_frame
        tf.word_wrap = True
        tf.auto_size = None
        tf._txBody.bodyPr.set("anchor", "ctr")

        p = tf.paragraphs[0]
        p.alignment = PP_ALIGN.LEFT

        run_n = p.add_run()
        run_n.text = f"{num}  "
        run_n.font.size = Pt(18)
        run_n.font.color.rgb = ACCENT_GREEN
        run_n.font.bold = True
        run_n.font.name = FONT_MAIN

        run_t = p.add_run()
        run_t.text = f"{title}   "
        run_t.font.size = Pt(14)
        run_t.font.color.rgb = TEXT_WHITE
        run_t.font.bold = True
        run_t.font.name = FONT_MAIN

        run_d = p.add_run()
        run_d.text = desc.replace("\n", " ")
        run_d.font.size = Pt(12)
        run_d.font.color.rgb = TEXT_LIGHT
        run_d.font.name = FONT_MAIN

    # --- Right side: what the analyst does (teal border) ---
    human_label = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE,
        Inches(6.6), Inches(2.1), Inches(2.0), Inches(0.5),
    )
    human_label.fill.solid()
    human_label.fill.fore_color.rgb = BG_SECTION
    human_label.line.color.rgb = ACCENT_TEAL
    human_label.line.width = Pt(1)
    tf_hl = human_label.text_frame
    tf_hl.word_wrap = True
    tf_hl._txBody.bodyPr.set("anchor", "ctr")
    p_hl = tf_hl.paragraphs[0]
    p_hl.alignment = PP_ALIGN.CENTER
    run_hl = p_hl.add_run()
    run_hl.text = "Analyst (focused)"
    run_hl.font.size = Pt(13)
    run_hl.font.color.rgb = ACCENT_TEAL
    run_hl.font.bold = True
    run_hl.font.name = FONT_MAIN

    human_steps = [
        ("5", "Review the verdict",
         "Read the AI\u2019s analysis, check the\nconfidence score, review the evidence"),
        ("6", "Approve or adjust",
         "Agree with the call or override it \u2014\neither way, takes minutes not hours"),
        ("7", "Move to remediation",
         "The analyst\u2019s time goes to fixing\nproblems, not researching them"),
    ]

    human_box_w = Inches(5.6)
    human_box_h = Inches(0.85)
    human_x = Inches(6.6)

    for i, (num, title, desc) in enumerate(human_steps):
        y = Inches(2.75) + Inches(i * 0.95)

        box = slide.shapes.add_shape(
            MSO_SHAPE.ROUNDED_RECTANGLE, human_x, y, human_box_w, human_box_h,
        )
        box.fill.solid()
        box.fill.fore_color.rgb = BG_SECTION
        box.line.color.rgb = ACCENT_TEAL
        box.line.width = Pt(1)

        tf = box.text_frame
        tf.word_wrap = True
        tf.auto_size = None
        tf._txBody.bodyPr.set("anchor", "ctr")

        p = tf.paragraphs[0]
        p.alignment = PP_ALIGN.LEFT

        run_n = p.add_run()
        run_n.text = f"{num}  "
        run_n.font.size = Pt(18)
        run_n.font.color.rgb = ACCENT_TEAL
        run_n.font.bold = True
        run_n.font.name = FONT_MAIN

        run_t = p.add_run()
        run_t.text = f"{title}   "
        run_t.font.size = Pt(14)
        run_t.font.color.rgb = TEXT_WHITE
        run_t.font.bold = True
        run_t.font.name = FONT_MAIN

        run_d = p.add_run()
        run_d.text = desc.replace("\n", " ")
        run_d.font.size = Pt(12)
        run_d.font.color.rgb = TEXT_LIGHT
        run_d.font.name = FONT_MAIN

    # Auto-escalation note in the remaining space on the right
    esc_y = Inches(2.75) + Inches(3 * 0.95)
    esc_box = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE, human_x, esc_y, human_box_w, auto_box_h,
    )
    esc_box.fill.solid()
    esc_box.fill.fore_color.rgb = RGBColor(0x14, 0x2E, 0x1E)
    esc_box.line.color.rgb = ACCENT_GREEN
    esc_box.line.width = Pt(1)

    tf_e = esc_box.text_frame
    tf_e.word_wrap = True
    tf_e.auto_size = None
    tf_e._txBody.bodyPr.set("anchor", "ctr")

    p_e = tf_e.paragraphs[0]
    p_e.alignment = PP_ALIGN.LEFT

    run_en = p_e.add_run()
    run_en.text = "\u21bb  "
    run_en.font.size = Pt(18)
    run_en.font.color.rgb = ACCENT_GREEN
    run_en.font.bold = True
    run_en.font.name = FONT_MAIN

    run_et = p_e.add_run()
    run_et.text = "Auto-escalation   "
    run_et.font.size = Pt(14)
    run_et.font.color.rgb = TEXT_WHITE
    run_et.font.bold = True
    run_et.font.name = FONT_MAIN

    run_ed = p_e.add_run()
    run_ed.text = "No response in 15 min? Next person up is notified automatically."
    run_ed.font.size = Pt(12)
    run_ed.font.color.rgb = TEXT_LIGHT
    run_ed.font.name = FONT_MAIN

    # Bottom line
    add_text(
        slide,
        "8 manual steps become 2.  The analyst\u2019s job shifts from "
        "research to review \u2014 and they can start remediating immediately.",
        left=Inches(1),
        top=Inches(6.4),
        width=Inches(11.333),
        height=Inches(0.6),
        size=Pt(18),
        color=ACCENT_GREEN,
        bold=True,
        align=PP_ALIGN.CENTER,
    )

    add_footer(slide)

    add_notes(
        slide,
        "TIMING: ~2 minutes.\n"
        "Walk through the left column first: DATES does steps 1\u20134 "
        "automatically in under 60 seconds. No human touch required.\n"
        "Then the right column: the analyst\u2019s job is now REVIEW, not "
        "research. They read the verdict, check the confidence score, "
        "and either approve or adjust. That\u2019s it.\n"
        "Step 7 is the key: the analyst goes straight to remediation. "
        "All the grunt work is done.\n"
        "Auto-escalation: if nobody reviews within 15 minutes, the system "
        "escalates on its own. Nothing sits.\n"
        "Close with: 8 steps become 2. Research becomes review. "
        "That\u2019s the transformation.",
    )


def slide_06_pipeline(prs):
    """Slide 6: How DATES Processes a Ticket — pipeline flow."""
    slide = _blank(prs)
    set_bg(slide)

    # Header
    add_text(
        slide,
        "How DATES Processes a Ticket",
        left=Inches(1),
        top=Inches(0.6),
        width=Inches(11.333),
        height=Inches(0.7),
        size=Pt(36),
        color=TEXT_WHITE,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    # Teal accent line
    add_accent_line(slide, top=Inches(1.4), left=Inches(1), width=Inches(4))

    # Pipeline flow — 6 rounded rectangle stages
    pipeline_stages = [
        ("Ticket\nArrives", Inches(0.5)),
        ("Read &\nUnderstand", Inches(2.5)),
        ("Plan the\nInvestigation", Inches(4.5)),
        ("Run\nthe Lookups", Inches(6.5)),
        ("Make\nthe Call", Inches(8.5)),
        ("Route &\nEscalate", Inches(10.5)),
    ]

    box_w = Inches(1.8)
    box_h = Inches(1.2)
    box_y = Inches(2.2)

    for label, x in pipeline_stages:
        shape = slide.shapes.add_shape(
            MSO_SHAPE.ROUNDED_RECTANGLE, x, box_y, box_w, box_h,
        )
        shape.fill.solid()
        shape.fill.fore_color.rgb = BG_SECTION
        shape.line.color.rgb = ACCENT_TEAL
        shape.line.width = Pt(1)

        tf = shape.text_frame
        tf.word_wrap = True
        tf.auto_size = None
        tf._txBody.bodyPr.set("anchor", "ctr")

        p = tf.paragraphs[0]
        p.alignment = PP_ALIGN.CENTER
        run = p.add_run()
        run.text = label
        run.font.size = Pt(14)
        run.font.color.rgb = ACCENT_TEAL
        run.font.bold = True
        run.font.name = FONT_MAIN

    # Arrow connectors between boxes (small teal rectangles)
    arrow_y = Inches(2.75)
    arrow_w = Inches(0.5)
    arrow_h = Pt(3)
    for i in range(5):
        ax = pipeline_stages[i][1] + box_w + Inches(0.1)
        arrow = slide.shapes.add_shape(
            MSO_SHAPE.RECTANGLE, ax, arrow_y, arrow_w, arrow_h,
        )
        arrow.fill.solid()
        arrow.fill.fore_color.rgb = ACCENT_TEAL
        arrow.line.fill.background()

    # Description bullets below pipeline
    add_bullets(
        slide,
        [
            "Threat indicators \u2014 suspicious IPs, file signatures, known vulnerabilities, affected machines \u2014 automatically extracted from the ticket",
            "The AI reads the ticket and plans its own investigation \u2014 no pre-programmed searches, every ticket gets a tailored approach",
            "All findings compiled from every source before the system makes its call",
        ],
        left=Inches(1),
        top=Inches(4.0),
        width=Inches(11.333),
        size=Pt(16),
        color=TEXT_LIGHT,
    )

    add_footer(slide)

    add_notes(
        slide,
        "TIMING: ~2 minutes.\n"
        "Walk through the pipeline left to right. Each box represents a distinct "
        "processing phase.\n"
        "Key points: the system reads the ticket and automatically identifies what "
        "matters \u2014 suspicious IPs, file signatures, affected machines. Then the AI "
        "plans its own research based on the ticket content. It\u2019s not running the "
        "same searches every time \u2014 it adapts to every incident.\n"
        "Results from all sources (malware databases, threat feeds, device health) are "
        "compiled before the triage decision is made.",
    )


def slide_07_architecture(prs):
    """Slide 7: Architecture — two-service design."""
    slide = _blank(prs)
    set_bg(slide)

    # Header
    add_text(
        slide,
        "How It\u2019s Built",
        left=Inches(1),
        top=Inches(0.6),
        width=Inches(11.333),
        height=Inches(0.7),
        size=Pt(36),
        color=TEXT_WHITE,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    # Subtitle
    add_text(
        slide,
        "Two isolated services \u2014 security by design",
        left=Inches(1),
        top=Inches(1.2),
        width=Inches(11.333),
        height=Inches(0.4),
        size=Pt(20),
        color=TEXT_LIGHT,
        italic=True,
        align=PP_ALIGN.LEFT,
    )

    # Teal accent line
    add_accent_line(slide, top=Inches(1.7), left=Inches(1), width=Inches(4))

    # --- Left box: DATES Engine ---
    left_box = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE,
        Inches(1), Inches(2.2), Inches(5), Inches(3.5),
    )
    left_box.fill.solid()
    left_box.fill.fore_color.rgb = BG_SECTION
    left_box.line.color.rgb = ACCENT_TEAL
    left_box.line.width = Pt(1)

    # DATES Engine label
    add_text(
        slide,
        "DATES Engine",
        left=Inches(1.3),
        top=Inches(2.3),
        width=Inches(4.4),
        height=Inches(0.4),
        size=Pt(20),
        color=ACCENT_TEAL,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    # Interior bullets — plain English
    left_items = [
        "Web application & dashboard",
        "AI decision engine",
        "Research and triage workflow",
        "Organization response playbooks",
        "Ticket lifecycle tracker",
        "Confidence scoring system",
    ]
    y_start = Inches(2.8)
    for i, item in enumerate(left_items):
        add_text(
            slide,
            f"\u2022 {item}",
            left=Inches(1.5),
            top=y_start + Inches(i * 0.4),
            width=Inches(4.2),
            height=Inches(0.35),
            size=Pt(14),
            color=TEXT_LIGHT,
        )

    # --- Right box: Credential Vault ---
    right_box = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE,
        Inches(7), Inches(2.2), Inches(5), Inches(3.5),
    )
    right_box.fill.solid()
    right_box.fill.fore_color.rgb = BG_SECTION
    right_box.line.color.rgb = ACCENT_TEAL
    right_box.line.width = Pt(1)

    # Proxy API label
    add_text(
        slide,
        "Credential Vault (Proxy API)",
        left=Inches(7.3),
        top=Inches(2.3),
        width=Inches(4.4),
        height=Inches(0.4),
        size=Pt(20),
        color=ACCENT_TEAL,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    # Interior bullets — plain English
    right_items = [
        "Completely separate service",
        "Holds all third-party passwords and keys",
        "The analysis engine never has direct access to credentials",
        "Connects to: malware databases, security tools, device management",
    ]
    for i, item in enumerate(right_items):
        add_text(
            slide,
            f"\u2022 {item}",
            left=Inches(7.5),
            top=y_start + Inches(i * 0.4),
            width=Inches(4.2),
            height=Inches(0.35),
            size=Pt(14),
            color=TEXT_LIGHT,
        )

    # Bottom line
    add_text(
        slide,
        "Even if the main system were compromised, third-party credentials remain isolated and protected.",
        left=Inches(1),
        top=Inches(6.2),
        width=Inches(11.333),
        height=Inches(0.5),
        size=Pt(16),
        color=TEXT_LIGHT,
        italic=True,
        align=PP_ALIGN.CENTER,
    )

    add_footer(slide)

    add_notes(
        slide,
        "TIMING: ~2 minutes.\n"
        "Two services by design. The DATES engine does the analysis \u2014 research, "
        "triage, escalation, dashboards. The Credential Vault isolates all "
        "third-party passwords and API keys.\n"
        "This means even if the main service is compromised, passwords for "
        "CrowdStrike, VirusTotal, etc. are never exposed.\n"
        "Secure authentication between the two services ensures they can "
        "communicate safely.",
    )


def slide_08_infrastructure(prs):
    """Slide 8: Infrastructure & Data Privacy."""
    slide = _blank(prs)
    set_bg(slide)

    # Header
    add_text(
        slide,
        "Infrastructure & Data Privacy",
        left=Inches(1),
        top=Inches(0.5),
        width=Inches(11.333),
        height=Inches(0.7),
        size=Pt(36),
        color=TEXT_WHITE,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    # Teal accent line
    add_accent_line(slide, top=Inches(1.4))

    # --- Three infrastructure boxes across the top ---

    infra_boxes = [
        (
            "Docker",
            "Containerized Deployment",
            [
                "Two isolated containers",
                "Analysis engine + credential vault",
                "One command to deploy everything",
                "Identical behavior in dev and production",
            ],
        ),
        (
            "AWS EC2",
            "Production Hosting",
            [
                "Our own cloud server",
                "Infrastructure as code \u2014 fully automated setup",
                "Managed cloud database",
                "Role-based access control",
            ],
        ),
        (
            "Azure AI Foundry",
            "Private Model Endpoint",
            [
                "Dedicated AI model instance \u2014 just for us",
                "Company data never used for training",
                "No shared infrastructure with other tenants",
                "Enterprise-grade data isolation",
            ],
        ),
    ]

    box_w = Inches(3.5)
    box_h = Inches(3.2)
    box_y = Inches(2.0)
    box_positions = [Inches(0.7), Inches(4.9), Inches(9.1)]

    for i, (title, subtitle, items) in enumerate(infra_boxes):
        x = box_positions[i]
        shape = slide.shapes.add_shape(
            MSO_SHAPE.ROUNDED_RECTANGLE, x, box_y, box_w, box_h,
        )
        shape.fill.solid()
        shape.fill.fore_color.rgb = BG_SECTION
        shape.line.color.rgb = ACCENT_TEAL
        shape.line.width = Pt(1)

        tf = shape.text_frame
        tf.word_wrap = True
        tf.auto_size = None

        # Title
        p_title = tf.paragraphs[0]
        p_title.alignment = PP_ALIGN.CENTER
        p_title.space_after = Pt(2)
        run_t = p_title.add_run()
        run_t.text = title
        run_t.font.size = Pt(22)
        run_t.font.bold = True
        run_t.font.color.rgb = ACCENT_TEAL
        run_t.font.name = FONT_MAIN

        # Subtitle
        p_sub = tf.add_paragraph()
        p_sub.alignment = PP_ALIGN.CENTER
        p_sub.space_after = Pt(12)
        run_s = p_sub.add_run()
        run_s.text = subtitle
        run_s.font.size = Pt(14)
        run_s.font.italic = True
        run_s.font.color.rgb = TEXT_LIGHT
        run_s.font.name = FONT_MAIN

        # Bullet items
        for item in items:
            p_item = tf.add_paragraph()
            p_item.alignment = PP_ALIGN.LEFT
            p_item.space_before = Pt(4)

            dash = p_item.add_run()
            dash.text = "\u2014 "
            dash.font.size = Pt(13)
            dash.font.color.rgb = ACCENT_TEAL
            dash.font.name = FONT_MAIN

            run_item = p_item.add_run()
            run_item.text = item
            run_item.font.size = Pt(13)
            run_item.font.color.rgb = TEXT_WHITE
            run_item.font.name = FONT_MAIN

    # Key data privacy message
    add_text(
        slide,
        "Zero data exposure \u2014 DATES runs on our infrastructure, "
        "the AI model runs on a private Azure endpoint, "
        "and no company data is ever used for model training.",
        left=Inches(1),
        top=Inches(5.6),
        width=Inches(11.333),
        height=Inches(0.8),
        size=Pt(18),
        color=ACCENT_GREEN,
        bold=True,
        align=PP_ALIGN.CENTER,
    )

    add_footer(slide)

    add_notes(
        slide,
        "TIMING: ~2 minutes.\n"
        "This slide addresses the elephant in the room: 'Are we sending our "
        "security data to OpenAI?'\n"
        "Answer: No. Three layers of isolation:\n"
        "1. DATES itself runs in Docker on our own cloud server\n"
        "2. The AI model is served via Azure AI Foundry \u2014 a private, "
        "dedicated endpoint provisioned just for our organization\n"
        "3. Azure\u2019s enterprise terms guarantee our data is never used "
        "for training and never leaves our tenant\n"
        "Key phrase: 'private model endpoint' \u2014 not self-hosted (we don\u2019t run GPUs), "
        "but enterprise-dedicated with full data isolation.",
    )


def slide_09_ai_engine(prs):
    """Slide 9: The AI Engine — how DATES thinks."""
    slide = _blank(prs)
    set_bg(slide)

    # Header
    add_text(
        slide,
        "The AI Engine",
        left=Inches(1),
        top=Inches(0.6),
        width=Inches(11.333),
        height=Inches(0.7),
        size=Pt(36),
        color=TEXT_WHITE,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    # Subtitle
    add_text(
        slide,
        "How DATES Thinks and Investigates",
        left=Inches(1),
        top=Inches(1.3),
        width=Inches(11.333),
        height=Inches(0.4),
        size=Pt(20),
        color=TEXT_LIGHT,
        italic=True,
        align=PP_ALIGN.LEFT,
    )

    # Teal accent line
    add_accent_line(slide, top=Inches(1.9), left=Inches(1), width=Inches(4))

    # Three feature blocks as rounded rect boxes
    features = [
        (
            Inches(2.2),
            "Adaptive Investigation",
            "The AI reads each ticket, identifies what matters \u2014 suspicious IPs, "
            "file signatures, affected machines \u2014 and plans a custom investigation. "
            "Every ticket gets a tailored approach, not a cookie-cutter search.",
        ),
        (
            Inches(3.8),
            "Precision-Calibrated Decisions",
            "Research and triage run in high-precision mode for consistent, repeatable "
            "results. The AI is configured to be analytical, not creative \u2014 the same "
            "evidence produces the same verdict every time.",
        ),
        (
            Inches(5.4),
            "Organization Response Playbooks",
            "Response procedures specific to the organization are loaded automatically based on "
            "incident type \u2014 malware, phishing, account compromise, insider threats. "
            "The AI doesn\u2019t just triage \u2014 it gives your team the exact steps to follow.",
        ),
    ]

    for y, title, desc in features:
        box = slide.shapes.add_shape(
            MSO_SHAPE.ROUNDED_RECTANGLE,
            Inches(1.5), y, Inches(10.3), Inches(1.4),
        )
        box.fill.solid()
        box.fill.fore_color.rgb = BG_SECTION
        box.line.color.rgb = ACCENT_TEAL
        box.line.width = Pt(1)

        tf = box.text_frame
        tf.word_wrap = True
        tf.auto_size = None

        # Title paragraph
        p_title = tf.paragraphs[0]
        p_title.alignment = PP_ALIGN.LEFT
        run_t = p_title.add_run()
        run_t.text = title
        run_t.font.size = Pt(18)
        run_t.font.color.rgb = ACCENT_TEAL
        run_t.font.bold = True
        run_t.font.name = FONT_MAIN

        # Description paragraph
        p_desc = tf.add_paragraph()
        p_desc.alignment = PP_ALIGN.LEFT
        p_desc.space_before = Pt(6)
        run_d = p_desc.add_run()
        run_d.text = desc
        run_d.font.size = Pt(14)
        run_d.font.color.rgb = TEXT_LIGHT
        run_d.font.bold = False
        run_d.font.name = FONT_MAIN

    add_footer(slide)

    add_notes(
        slide,
        "TIMING: ~2 minutes.\n"
        "This slide explains how the AI actually works in terms anyone can follow.\n"
        "Adaptive: the AI reads the ticket and plans its own research. "
        "No hardcoded queries \u2014 every ticket gets a tailored investigation.\n"
        "Precision: the AI is tuned for consistency, not creativity. You get the "
        "same quality verdict every time, not hallucinated responses.\n"
        "Playbooks: organization-specific response procedures are loaded based on incident "
        "type. The AI doesn\u2019t just triage \u2014 it gives you the next steps.",
    )


def slide_10_data_sources(prs):
    """Slide 10: Where DATES Gets Its Intelligence — EC + CrowdStrike."""
    slide = _blank(prs)
    set_bg(slide)

    # Header
    add_text(
        slide,
        "Where DATES Gets Its Intelligence",
        left=Inches(1),
        top=Inches(0.5),
        width=Inches(11.333),
        height=Inches(0.7),
        size=Pt(36),
        color=TEXT_WHITE,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    # Subtitle
    add_text(
        slide,
        "Real enterprise data from the tools the SOC already uses",
        left=Inches(1),
        top=Inches(1.1),
        width=Inches(11.333),
        height=Inches(0.4),
        size=Pt(18),
        color=TEXT_LIGHT,
        italic=True,
        align=PP_ALIGN.LEFT,
    )

    # Teal accent line
    add_accent_line(slide, top=Inches(1.6), left=Inches(1), width=Inches(4))

    # --- Left box: Endpoint Central ---
    left_box = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE,
        Inches(0.7), Inches(2.0), Inches(5.8), Inches(4.2),
    )
    left_box.fill.solid()
    left_box.fill.fore_color.rgb = BG_SECTION
    left_box.line.color.rgb = ACCENT_TEAL
    left_box.line.width = Pt(1)

    add_text(
        slide,
        "Endpoint Central",
        left=Inches(1.0),
        top=Inches(2.1),
        width=Inches(5.2),
        height=Inches(0.4),
        size=Pt(22),
        color=ACCENT_TEAL,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    add_text(
        slide,
        "Knows every device",
        left=Inches(1.0),
        top=Inches(2.5),
        width=Inches(5.2),
        height=Inches(0.3),
        size=Pt(14),
        color=TEXT_LIGHT,
        italic=True,
        align=PP_ALIGN.LEFT,
    )

    ec_items = [
        "Operating system, version, and build number",
        "Currently logged-in user and their role",
        "Every installed application (40\u2013190 per device)",
        "Missing critical and security patches",
        "Agent health \u2014 is the device checking in?",
        "Automatic security risk scoring (0\u2013100)",
    ]
    for i, item in enumerate(ec_items):
        add_text(
            slide,
            f"\u2022 {item}",
            left=Inches(1.2),
            top=Inches(3.0) + Inches(i * 0.38),
            width=Inches(5.0),
            height=Inches(0.35),
            size=Pt(13),
            color=TEXT_LIGHT,
        )

    # Asset criticality callout inside EC box
    add_text(
        slide,
        "Asset Criticality: DATES scores each device based on what\u2019s "
        "installed \u2014 a finance server with SQL and QuickBooks is treated "
        "very differently than a shared laptop.",
        left=Inches(1.0),
        top=Inches(5.4),
        width=Inches(5.2),
        height=Inches(0.7),
        size=Pt(12),
        color=ACCENT_GREEN,
        italic=True,
        align=PP_ALIGN.LEFT,
    )

    # --- Right box: CrowdStrike Falcon ---
    right_box = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE,
        Inches(6.8), Inches(2.0), Inches(5.8), Inches(4.2),
    )
    right_box.fill.solid()
    right_box.fill.fore_color.rgb = BG_SECTION
    right_box.line.color.rgb = ACCENT_TEAL
    right_box.line.width = Pt(1)

    add_text(
        slide,
        "CrowdStrike Falcon",
        left=Inches(7.1),
        top=Inches(2.1),
        width=Inches(5.2),
        height=Inches(0.4),
        size=Pt(22),
        color=ACCENT_TEAL,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    add_text(
        slide,
        "Knows every threat",
        left=Inches(7.1),
        top=Inches(2.5),
        width=Inches(5.2),
        height=Inches(0.3),
        size=Pt(14),
        color=TEXT_LIGHT,
        italic=True,
        align=PP_ALIGN.LEFT,
    )

    cs_items = [
        "Active detections on any device by name or indicator",
        "Attack tactics and techniques (what the attacker did)",
        "Commands executed and files involved",
        "Device details \u2014 platform, status, domain membership",
        "Fleet-wide indicator search \u2014 is this threat anywhere else?",
        "Severity and status of every detection",
    ]
    for i, item in enumerate(cs_items):
        add_text(
            slide,
            f"\u2022 {item}",
            left=Inches(7.3),
            top=Inches(3.0) + Inches(i * 0.38),
            width=Inches(5.0),
            height=Inches(0.35),
            size=Pt(13),
            color=TEXT_LIGHT,
        )

    # Fleet-wide callout inside CS box
    add_text(
        slide,
        "Fleet-Wide Search: When DATES finds a suspicious indicator, "
        "it automatically checks whether that same threat has appeared "
        "on any other device in the organization.",
        left=Inches(7.1),
        top=Inches(5.4),
        width=Inches(5.2),
        height=Inches(0.7),
        size=Pt(12),
        color=ACCENT_GREEN,
        italic=True,
        align=PP_ALIGN.LEFT,
    )

    # Bottom line
    add_text(
        slide,
        "DATES doesn\u2019t analyze in a vacuum \u2014 it has the full picture before making a call.",
        left=Inches(1),
        top=Inches(6.5),
        width=Inches(11.333),
        height=Inches(0.4),
        size=Pt(18),
        color=ACCENT_GREEN,
        bold=True,
        align=PP_ALIGN.CENTER,
    )

    add_footer(slide)

    add_notes(
        slide,
        "TIMING: ~2 minutes.\n"
        "This slide answers: 'Where does the AI get its information?'\n"
        "Endpoint Central: DATES knows the device \u2014 OS, user, software, "
        "patch status, risk level. It scores asset criticality based on "
        "what's installed. A finance server with SQL Server gets a higher "
        "criticality multiplier than a shared laptop.\n"
        "CrowdStrike: DATES knows the threats \u2014 active detections, attack "
        "patterns, even fleet-wide searches. If a suspicious hash appears "
        "on one machine, DATES checks if it's on ANY other machine.\n"
        "Key point: this is real integration with the SOC\u2019s actual tools, "
        "not a generic AI reading ticket text.",
    )


def slide_11_context_compression(prs):
    """Slide 11: Context Compression — how DATES distills data for AI analysis."""
    slide = _blank(prs)
    set_bg(slide)

    # Header
    add_text(
        slide,
        "Intelligent Context Compression",
        left=Inches(1),
        top=Inches(0.5),
        width=Inches(11.333),
        height=Inches(0.7),
        size=Pt(36),
        color=TEXT_WHITE,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    # Subtitle
    add_text(
        slide,
        "A single ticket generates hundreds of pages of raw data. "
        "DATES distills it to just what matters.",
        left=Inches(1),
        top=Inches(1.15),
        width=Inches(11.333),
        height=Inches(0.4),
        size=Pt(18),
        color=TEXT_LIGHT,
        italic=True,
        align=PP_ALIGN.LEFT,
    )

    # Teal accent line
    add_accent_line(slide, top=Inches(1.65), left=Inches(1), width=Inches(4))

    # --- 5 compression technique boxes in a grid ---
    techniques = [
        # Row 1
        (
            Inches(0.7), Inches(2.1),
            "Software Ranking",
            "100\u2013190 installed apps ranked by\nsecurity relevance \u2192 top 25 included",
            "Critical apps (databases, security tools)\nalways make the cut",
        ),
        (
            Inches(4.6), Inches(2.1),
            "Threat Intel Summaries",
            "Full malware reports and reputation\ndata compressed to one-line verdicts",
            "e.g. suspicious hash \u2192 \u201cmalicious,\n45 detections, Trojan family\u201d",
        ),
        (
            Inches(8.5), Inches(2.1),
            "Device Context Flattening",
            "Nested technical data converted to\na readable summary paragraph",
            "Risk level + top factors + key software\nin plain English",
        ),
        # Row 2
        (
            Inches(0.7), Inches(4.2),
            "Risk Prioritization",
            "Dozens of risk factors distilled to\nthe 3 most important for the AI",
            "Full list preserved in audit trail\nfor compliance review",
        ),
        (
            Inches(4.6), Inches(4.2),
            "Search Result Filtering",
            "Web research filtered to top 10\nmost relevant results only",
            "Irrelevant results discarded before\nthe AI ever sees them",
        ),
    ]

    tech_w = Inches(3.6)
    tech_h = Inches(1.8)

    for x, y, title, desc, detail in techniques:
        box = slide.shapes.add_shape(
            MSO_SHAPE.ROUNDED_RECTANGLE, x, y, tech_w, tech_h,
        )
        box.fill.solid()
        box.fill.fore_color.rgb = BG_SECTION
        box.line.color.rgb = ACCENT_TEAL
        box.line.width = Pt(1)

        tf = box.text_frame
        tf.word_wrap = True
        tf.auto_size = None

        # Title
        p_title = tf.paragraphs[0]
        p_title.alignment = PP_ALIGN.LEFT
        p_title.space_after = Pt(4)
        run_t = p_title.add_run()
        run_t.text = title
        run_t.font.size = Pt(16)
        run_t.font.color.rgb = ACCENT_TEAL
        run_t.font.bold = True
        run_t.font.name = FONT_MAIN

        # Description
        p_desc = tf.add_paragraph()
        p_desc.alignment = PP_ALIGN.LEFT
        p_desc.space_after = Pt(4)
        run_d = p_desc.add_run()
        run_d.text = desc
        run_d.font.size = Pt(12)
        run_d.font.color.rgb = TEXT_LIGHT
        run_d.font.name = FONT_MAIN

        # Detail
        p_detail = tf.add_paragraph()
        p_detail.alignment = PP_ALIGN.LEFT
        run_dt = p_detail.add_run()
        run_dt.text = detail
        run_dt.font.size = Pt(11)
        run_dt.font.color.rgb = TEXT_DIM
        run_dt.font.italic = True
        run_dt.font.name = FONT_MAIN

    # --- Result stat box (bottom right of row 2) ---
    result_box = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE,
        Inches(8.5), Inches(4.2), tech_w, tech_h,
    )
    result_box.fill.solid()
    result_box.fill.fore_color.rgb = RGBColor(0x14, 0x2E, 0x1E)  # dark green
    result_box.line.color.rgb = ACCENT_GREEN
    result_box.line.width = Pt(2)

    tf_r = result_box.text_frame
    tf_r.word_wrap = True
    tf_r.auto_size = None
    tf_r._txBody.bodyPr.set("anchor", "ctr")

    p_stat = tf_r.paragraphs[0]
    p_stat.alignment = PP_ALIGN.CENTER
    run_stat = p_stat.add_run()
    run_stat.text = "80\u201390%"
    run_stat.font.size = Pt(36)
    run_stat.font.color.rgb = ACCENT_GREEN
    run_stat.font.bold = True
    run_stat.font.name = FONT_MAIN

    p_label = tf_r.add_paragraph()
    p_label.alignment = PP_ALIGN.CENTER
    run_label = p_label.add_run()
    run_label.text = "less data sent to AI"
    run_label.font.size = Pt(14)
    run_label.font.color.rgb = TEXT_WHITE
    run_label.font.name = FONT_MAIN

    p_sub = tf_r.add_paragraph()
    p_sub.alignment = PP_ALIGN.CENTER
    p_sub.space_before = Pt(4)
    run_sub = p_sub.add_run()
    run_sub.text = "Faster decisions. Lower cost.\nNothing important lost."
    run_sub.font.size = Pt(11)
    run_sub.font.color.rgb = TEXT_LIGHT
    run_sub.font.italic = True
    run_sub.font.name = FONT_MAIN

    # Bottom line
    add_text(
        slide,
        "The AI only sees what matters \u2014 the rest is preserved in the audit trail.",
        left=Inches(1),
        top=Inches(6.3),
        width=Inches(11.333),
        height=Inches(0.4),
        size=Pt(16),
        color=TEXT_LIGHT,
        italic=True,
        align=PP_ALIGN.CENTER,
    )

    add_footer(slide)

    add_notes(
        slide,
        "TIMING: ~2 minutes.\n"
        "This slide explains why DATES is both fast AND accurate.\n"
        "Problem: a single ticket can generate hundreds of KB of raw data \u2014 "
        "device info, 190 installed apps, malware reports, web research results, "
        "IP reputation data. Dumping all of that on the AI wastes time and money.\n\n"
        "Software Ranking: old approach sent first 10 apps alphabetically. Now we "
        "rank all apps by security relevance and send top 25. A database server "
        "or security tool always makes the cut, even if it starts with 'Z'.\n\n"
        "Threat Intel: full VirusTotal reports are 1\u20132 KB each. We compress to "
        "one line: 'malicious, 45 detections, Trojan family.' Same signal, 90% "
        "fewer tokens.\n\n"
        "Device Flattening: instead of nested technical data structures, the AI gets "
        "a readable paragraph: 'Windows 10, Finance user, 1 critical patch missing, "
        "risk level MEDIUM.'\n\n"
        "Risk Prioritization: dozens of risk factors distilled to the 3 most important. "
        "The full list is preserved for audit \u2014 nothing is deleted, just prioritized.\n\n"
        "Result: 80\u201390% less data sent to the AI. Faster, cheaper, and the AI "
        "actually performs better with focused context than with information overload.",
    )


def slide_12_guardrails(prs):
    """Slide 12: Guard Rails & Confidence Scoring."""
    slide = _blank(prs)
    set_bg(slide)

    # Header
    add_text(
        slide,
        "Guard Rails & Confidence Scoring",
        left=Inches(1),
        top=Inches(0.6),
        width=Inches(11.333),
        height=Inches(0.7),
        size=Pt(36),
        color=TEXT_WHITE,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    # Teal accent line
    add_accent_line(slide, top=Inches(1.4), left=Inches(1), width=Inches(4))

    # Left section: 7-Dimension Confidence Score
    add_text(
        slide,
        "7-Dimension Confidence Score",
        left=Inches(1),
        top=Inches(2.0),
        width=Inches(5.5),
        height=Inches(0.4),
        size=Pt(20),
        color=ACCENT_TEAL,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    add_text(
        slide,
        "Every verdict includes a confidence score built\nfrom seven independent checks:",
        left=Inches(1),
        top=Inches(2.5),
        width=Inches(5.5),
        height=Inches(0.5),
        size=Pt(14),
        color=TEXT_LIGHT,
        italic=True,
        align=PP_ALIGN.LEFT,
    )

    dimensions = [
        "How strong is the evidence?",
        "Did all data sources respond?",
        "Does this fit a known attack pattern?",
        "Is there a proven response procedure?",
        "Does the evidence support the severity rating?",
        "Have we seen this before?",
        "Do analysts agree with the AI\u2019s calls?",
    ]
    for i, dim in enumerate(dimensions):
        add_text(
            slide,
            f"\u2022 {dim}",
            left=Inches(1.2),
            top=Inches(3.1) + Inches(i * 0.36),
            width=Inches(5),
            height=Inches(0.35),
            size=Pt(13),
            color=TEXT_LIGHT,
        )

    # Right section: Safety Mechanisms
    add_text(
        slide,
        "Built-In Safety Checks",
        left=Inches(7),
        top=Inches(2.0),
        width=Inches(5.5),
        height=Inches(0.4),
        size=Pt(20),
        color=ACCENT_GREEN,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    add_bullets(
        slide,
        [
            "Built-in skepticism \u2014 requires stronger proof to call something \u201csafe\u201d than to flag it as dangerous",
            "Tracks which data sources succeeded, failed, or gave partial results",
            "Won\u2019t mark anything \u201cCritical\u201d without solid proof of active exploitation",
            "Self-correction \u2014 re-evaluates automatically if the verdict doesn\u2019t match the evidence",
            "Missing data lowers the score instead of being hidden",
        ],
        left=Inches(7),
        top=Inches(2.6),
        width=Inches(5.5),
        size=Pt(14),
        color=TEXT_LIGHT,
        dash_color=ACCENT_GREEN,
    )

    # Closing line
    add_text(
        slide,
        "The system knows what it doesn\u2019t know \u2014 and tells you.",
        left=Inches(1),
        top=Inches(6.2),
        width=Inches(11.333),
        height=Inches(0.5),
        size=Pt(18),
        color=ACCENT_GREEN,
        italic=True,
        align=PP_ALIGN.CENTER,
    )

    add_footer(slide)

    add_notes(
        slide,
        "TIMING: ~2 minutes.\n"
        "This is a critical trust-building slide. The AI doesn\u2019t just give you "
        "an answer \u2014 it tells you how confident it is and why.\n"
        "Seven dimensions means you know exactly where the confidence is coming "
        "from. If a data source didn\u2019t respond, the score drops.\n"
        "Built-in skepticism: the system is deliberately harder on itself when "
        "calling something safe. It\u2019s easier to flag something as dangerous than "
        "to dismiss it. This prevents false negatives.\n"
        "Key message: the system is designed to be skeptical of its own conclusions.",
    )


def slide_13_stateful(prs):
    """Slide 13: Every Ticket Has a Defined Journey — lifecycle tracking."""
    slide = _blank(prs)
    set_bg(slide)

    # Header
    add_text(
        slide,
        "Every Ticket Has a Defined Journey",
        left=Inches(1),
        top=Inches(0.6),
        width=Inches(11.333),
        height=Inches(0.7),
        size=Pt(36),
        color=TEXT_WHITE,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    # Subtitle explaining concept
    add_text(
        slide,
        "No shortcuts, no skipped steps, no tickets lost in limbo",
        left=Inches(1),
        top=Inches(1.2),
        width=Inches(11.333),
        height=Inches(0.4),
        size=Pt(18),
        color=TEXT_LIGHT,
        italic=True,
        align=PP_ALIGN.LEFT,
    )

    # Teal accent line
    add_accent_line(slide, top=Inches(1.7), left=Inches(1), width=Inches(4))

    # State machine diagram — 6 states in 2 rows of 3
    # Using plain English names instead of developer state names
    states = [
        # Row 1 — happy path
        ("New", Inches(1.5), Inches(2.4), ACCENT_GREEN),
        ("Investigating", Inches(5.0), Inches(2.4), ACCENT_TEAL),
        ("Awaiting\nHuman Review", Inches(8.5), Inches(2.4), ACCENT_TEAL),
        # Row 2
        ("Building\nthe Report", Inches(1.5), Inches(4.4), ACCENT_TEAL),
        ("Problem\nDetected", Inches(5.0), Inches(4.4), ACCENT_RED),
        ("Resolved", Inches(8.5), Inches(4.4), ACCENT_GREEN),
    ]

    state_w = Inches(3.0)
    state_h = Inches(1.2)

    for name, x, y, border_color in states:
        shape = slide.shapes.add_shape(
            MSO_SHAPE.ROUNDED_RECTANGLE, x, y, state_w, state_h,
        )
        shape.fill.solid()
        shape.fill.fore_color.rgb = BG_SECTION
        shape.line.color.rgb = border_color
        shape.line.width = Pt(2)

        tf = shape.text_frame
        tf.word_wrap = True
        tf.auto_size = None
        tf._txBody.bodyPr.set("anchor", "ctr")

        p = tf.paragraphs[0]
        p.alignment = PP_ALIGN.CENTER
        run = p.add_run()
        run.text = name
        run.font.size = Pt(16)
        run.font.color.rgb = border_color
        run.font.bold = True
        run.font.name = FONT_MAIN

    # Description bullets below — plain English
    add_bullets(
        slide,
        [
            "Every ticket follows a defined path from arrival to resolution \u2014 no exceptions",
            "If something goes wrong, the system catches it and flags it \u2014 nothing fails silently",
            "When confidence is low, the system pauses for human review instead of guessing",
            "You can see exactly where every ticket is at any moment",
        ],
        left=Inches(1),
        top=Inches(5.8),
        width=Inches(11.333),
        size=Pt(15),
        color=TEXT_LIGHT,
    )

    add_footer(slide)

    add_notes(
        slide,
        "TIMING: ~1.5 minutes.\n"
        "This slide is about engineering discipline and reliability.\n"
        "The concept: every ticket goes through a well-defined lifecycle. "
        "Think of it like a conveyor belt with quality checkpoints.\n"
        "New \u2192 Investigating \u2192 Resolved is the normal path. "
        "But if something goes wrong, the \u2018Problem Detected\u2019 stage catches it.\n"
        "\u2018Awaiting Human Review\u2019 is key: when the system isn\u2019t confident enough, "
        "it PAUSES and asks a human instead of guessing.\n"
        "Every transition is logged. No ticket silently disappears.",
    )


def slide_14_communication(prs):
    """Slide 14: The DATES Communication Layer."""
    slide = _blank(prs)
    set_bg(slide)

    # Header
    add_text(
        slide,
        "The DATES Communication Layer",
        left=Inches(1),
        top=Inches(0.6),
        width=Inches(11.333),
        height=Inches(0.7),
        size=Pt(36),
        color=TEXT_WHITE,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    # Teal accent line
    add_accent_line(slide, top=Inches(1.4), left=Inches(1), width=Inches(4))

    # Four feature blocks in a 2x2 grid
    blocks = [
        # (x, y, title, line1, line2)
        (Inches(1), Inches(2.2), "Full Audit Trail",
         "Every action, decision, and notification is recorded",
         "Structured format ready for compliance audits"),
        (Inches(7), Inches(2.2), "Smart Notification Routing",
         "Configurable rules decide who gets notified and how",
         "Routes to Teams, Email, or Jira based on severity and type"),
        (Inches(1), Inches(4.3), "Escalation Service",
         "Tiered timeouts \u2014 15 min \u2192 Teams alert \u2192 Email \u2192 Manager",
         "Nothing sits unacknowledged"),
        (Inches(7), Inches(4.3), "Executive Digest",
         "AI-generated weekly summaries of security operations",
         "Delivered via email to leadership"),
    ]

    block_w = Inches(5.5)
    block_h = Inches(1.8)

    for x, y, title, line1, line2 in blocks:
        box = slide.shapes.add_shape(
            MSO_SHAPE.ROUNDED_RECTANGLE, x, y, block_w, block_h,
        )
        box.fill.solid()
        box.fill.fore_color.rgb = BG_SECTION
        box.line.color.rgb = ACCENT_TEAL
        box.line.width = Pt(1)

        tf = box.text_frame
        tf.word_wrap = True
        tf.auto_size = None

        # Title
        p_title = tf.paragraphs[0]
        p_title.alignment = PP_ALIGN.LEFT
        run_t = p_title.add_run()
        run_t.text = title
        run_t.font.size = Pt(18)
        run_t.font.color.rgb = ACCENT_TEAL
        run_t.font.bold = True
        run_t.font.name = FONT_MAIN

        # Line 1
        p1 = tf.add_paragraph()
        p1.alignment = PP_ALIGN.LEFT
        p1.space_before = Pt(8)
        run1 = p1.add_run()
        run1.text = line1
        run1.font.size = Pt(14)
        run1.font.color.rgb = TEXT_LIGHT
        run1.font.name = FONT_MAIN

        # Line 2
        p2 = tf.add_paragraph()
        p2.alignment = PP_ALIGN.LEFT
        p2.space_before = Pt(4)
        run2 = p2.add_run()
        run2.text = line2
        run2.font.size = Pt(14)
        run2.font.color.rgb = TEXT_LIGHT
        run2.font.name = FONT_MAIN

    add_footer(slide)

    add_notes(
        slide,
        "TIMING: ~1.5 minutes.\n"
        "Four pillars of communication. Walk through each box briefly.\n"
        "Audit Trail: every action is recorded \u2014 compliance teams "
        "can see exactly what DATES did and why.\n"
        "Notification Routing: configurable rules determine who gets notified "
        "and how. Different severity levels go to different people.\n"
        "Escalation Service: tiered timeouts ensure nothing sits. 15 min \u2192 "
        "Teams notification \u2192 email \u2192 manager escalation.\n"
        "Executive Digest: AI-generated weekly summaries delivered to leadership.",
    )


# ---------------------------------------------------------------------------
# Slide Builders — THE PROOF (slides 15-17)
# ---------------------------------------------------------------------------


def slide_15_demo(prs):
    """Slide 15: DATES in action — screenshot placeholders + live demo."""
    slide = _blank(prs)
    set_bg(slide)

    # Header
    add_text(
        slide,
        "DATES In Action",
        left=Inches(1),
        top=Inches(0.4),
        width=Inches(11.333),
        height=Inches(0.7),
        size=Pt(40),
        color=TEXT_WHITE,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    # Teal accent line
    add_accent_line(slide, top=Inches(1.3))

    # Three screenshot images side by side
    _dir = os.path.dirname(os.path.abspath(__file__))
    img_y = Inches(1.6)
    img_w = Inches(4.1)
    img_h = Inches(3.6)

    screenshots = [
        (
            os.path.join(_dir, "screenshot_dashboard.png"),
            Inches(0.5),
            "Operations Dashboard",
            "Real-time priority queue, threat pulse, device risk map,\ncost analysis, and anomaly detection",
        ),
        (
            os.path.join(_dir, "screenshot_executive.png"),
            Inches(4.7),
            "Executive Command Center",
            "KPI scorecards, AI-generated executive brief,\n7-day ticket volume chart, verdict distribution",
        ),
        (
            os.path.join(_dir, "screenshot_analytics.png"),
            Inches(8.9),
            "AI Analytics",
            "53 tickets analyzed at 70.7% avg confidence,\nconfidence distribution, verdict breakdown, recommended actions",
        ),
    ]

    label_y = img_y + img_h + Inches(0.05)
    callout_y = label_y + Inches(0.35)

    for img_path, x, label, callout in screenshots:
        slide.shapes.add_picture(img_path, x, img_y, img_w, img_h)

        # Feature label
        add_text(
            slide,
            label,
            left=x,
            top=label_y,
            width=img_w,
            height=Inches(0.35),
            size=Pt(14),
            color=ACCENT_TEAL,
            bold=True,
            align=PP_ALIGN.CENTER,
        )

        # Feature callout text
        add_text(
            slide,
            callout,
            left=x,
            top=callout_y,
            width=img_w,
            height=Inches(0.65),
            size=Pt(10),
            color=TEXT_LIGHT,
            align=PP_ALIGN.CENTER,
        )

    # "Live demo follows" text
    add_text(
        slide,
        "\u25b6 Live demo follows",
        left=Inches(1),
        top=Inches(6.6),
        width=Inches(11.333),
        height=Inches(0.4),
        size=Pt(16),
        color=ACCENT_TEAL,
        italic=True,
        align=PP_ALIGN.CENTER,
    )

    add_footer(slide)

    add_notes(
        slide,
        "TIMING: ~3-5 minutes (with live demo).\n"
        "Screenshots are backup. Plan to switch to the live system.\n\n"
        "DEMO FLOW:\n"
        "1. Open /executive \u2014 let them scan the 5 KPI cards (15 sec)\n"
        "2. Read the AI-generated narrative aloud\n"
        "3. Click into a ticket \u2014 show the confidence breakdown\n"
        "4. Scroll to analysis health \u2014 show gap tracking\n"
        "5. Show the activity timeline \u2014 every action logged\n"
        "6. Optional: show CSV/PDF export\n\n"
        "If demo fails, these screenshots cover you.",
    )


def slide_15b_cost_breakdown(prs):
    """Slide 15b: What DATES Costs to Run — infrastructure + AI cost breakdown."""
    slide = _blank(prs)
    set_bg(slide)

    # Header
    add_text(
        slide,
        "What DATES Costs to Run",
        left=Inches(1),
        top=Inches(0.4),
        width=Inches(11.333),
        height=Inches(0.7),
        size=Pt(40),
        color=TEXT_WHITE,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    # Teal accent line
    add_accent_line(slide, top=Inches(1.2))

    # --- Infrastructure Costs Table (left) ---
    add_text(
        slide,
        "Infrastructure Costs (monthly)",
        left=Inches(0.5),
        top=Inches(1.5),
        width=Inches(6),
        height=Inches(0.4),
        size=Pt(18),
        color=ACCENT_TEAL,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    infra_rows = 7
    infra_cols = 2
    infra_tbl = slide.shapes.add_table(
        infra_rows, infra_cols,
        Inches(0.5), Inches(2.0), Inches(5.8), Inches(2.8),
    )
    infra_table = infra_tbl.table
    infra_table.columns[0].width = Inches(3.6)
    infra_table.columns[1].width = Inches(2.2)

    infra_data = [
        ["Item", "Cost"],
        ["AWS EC2 (t3a.medium)", "~$30/mo"],
        ["EBS Storage (100GB gp3)", "~$8/mo"],
        ["DynamoDB (on-demand)", "~$5-15/mo"],
        ["Elastic IP", "Free (while attached)"],
        ["Data Transfer", "~$2-5/mo"],
        ["Infrastructure Total", "~$45-58/mo"],
    ]

    dates_bg = RGBColor(0x14, 0x2E, 0x1E)

    for r in range(infra_rows):
        for c in range(infra_cols):
            cell = infra_table.cell(r, c)
            cell.text = ""
            p = cell.text_frame.paragraphs[0]
            p.alignment = PP_ALIGN.LEFT if c == 0 else PP_ALIGN.RIGHT
            run = p.add_run()
            run.text = infra_data[r][c]
            run.font.size = Pt(13)
            run.font.name = FONT_MAIN

            if r == 0:
                cell.fill.solid()
                cell.fill.fore_color.rgb = TABLE_HEADER
                run.font.color.rgb = TEXT_WHITE
                run.font.bold = True
            elif r == infra_rows - 1:
                cell.fill.solid()
                cell.fill.fore_color.rgb = dates_bg
                run.font.color.rgb = ACCENT_GREEN
                run.font.bold = True
            else:
                cell.fill.solid()
                cell.fill.fore_color.rgb = TABLE_ROW_ALT if r % 2 == 1 else BG_DARK
                run.font.color.rgb = TEXT_LIGHT

    # --- AI / API Costs Table (right) ---
    add_text(
        slide,
        "AI / API Costs (monthly, ~80 tickets/mo)",
        left=Inches(7),
        top=Inches(1.5),
        width=Inches(6),
        height=Inches(0.4),
        size=Pt(18),
        color=ACCENT_TEAL,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    api_rows = 5
    api_cols = 2
    api_tbl = slide.shapes.add_table(
        api_rows, api_cols,
        Inches(7), Inches(2.0), Inches(5.8), Inches(2.1),
    )
    api_table = api_tbl.table
    api_table.columns[0].width = Inches(3.6)
    api_table.columns[1].width = Inches(2.2)

    api_data = [
        ["Item", "Cost"],
        ["Azure AI Foundry (GPT model)", "~$8-15/mo"],
        ["VirusTotal API", "Free tier"],
        ["Tavily Search API", "~$5/mo"],
        ["AI/API Total", "~$13-20/mo"],
    ]

    for r in range(api_rows):
        for c in range(api_cols):
            cell = api_table.cell(r, c)
            cell.text = ""
            p = cell.text_frame.paragraphs[0]
            p.alignment = PP_ALIGN.LEFT if c == 0 else PP_ALIGN.RIGHT
            run = p.add_run()
            run.text = api_data[r][c]
            run.font.size = Pt(13)
            run.font.name = FONT_MAIN

            if r == 0:
                cell.fill.solid()
                cell.fill.fore_color.rgb = TABLE_HEADER
                run.font.color.rgb = TEXT_WHITE
                run.font.bold = True
            elif r == api_rows - 1:
                cell.fill.solid()
                cell.fill.fore_color.rgb = dates_bg
                run.font.color.rgb = ACCENT_GREEN
                run.font.bold = True
            else:
                cell.fill.solid()
                cell.fill.fore_color.rgb = TABLE_ROW_ALT if r % 2 == 1 else BG_DARK
                run.font.color.rgb = TEXT_LIGHT

    # --- Grand Total ---
    # Grand total box
    total_box = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE,
        Inches(2.5), Inches(5.0), Inches(8.3), Inches(0.7),
    )
    total_box.fill.solid()
    total_box.fill.fore_color.rgb = dates_bg
    total_box.line.color.rgb = ACCENT_GREEN
    total_box.line.width = Pt(2)

    tf_total = total_box.text_frame
    tf_total.word_wrap = True
    tf_total.auto_size = None
    tf_total._txBody.bodyPr.set("anchor", "ctr")

    p_total = tf_total.paragraphs[0]
    p_total.alignment = PP_ALIGN.CENTER
    run_total = p_total.add_run()
    run_total.text = (
        "Grand Total: ~$58-78/month"
        "   (vs ~$1,080/mo manual labor cost at $36/hr x 29 hrs/mo)"
    )
    run_total.font.size = Pt(18)
    run_total.font.color.rgb = ACCENT_GREEN
    run_total.font.bold = True
    run_total.font.name = FONT_MAIN

    # --- Closing line ---
    add_text(
        slide,
        "DATES costs less per month than a single hour of analyst time"
        " -- and covers every ticket, every severity, 24/7.",
        left=Inches(1),
        top=Inches(5.9),
        width=Inches(11.333),
        height=Inches(0.7),
        size=Pt(18),
        color=TEXT_LIGHT,
        italic=True,
        align=PP_ALIGN.CENTER,
    )

    add_footer(slide)

    add_notes(
        slide,
        "TIMING: ~1.5 minutes.\n"
        "Walk through each cost category briefly.\n\n"
        "Infrastructure: a single t3a.medium EC2 instance (~$30/mo) runs both "
        "Docker containers. EBS storage is ~$8/mo for 100GB. DynamoDB on-demand "
        "is $5-15 depending on ticket volume. Elastic IP is free while attached. "
        "Data transfer is minimal at $2-5/mo.\n\n"
        "AI/API: Azure AI Foundry is the biggest variable at $8-15/mo depending "
        "on ticket complexity and volume. VirusTotal free tier covers our needs. "
        "Tavily search is ~$5/mo.\n\n"
        "Grand total: $58-78/month for FULL automated triage of every ticket.\n\n"
        "Compare to manual cost: at $36/hr analyst rate, 29 hours/month of triage "
        "work costs ~$1,080/month. DATES replaces that at 5-7% of the cost.\n\n"
        "Key line: DATES costs less per month than ONE HOUR of analyst time. "
        "Let that sink in.",
    )


def slide_16_roi(prs):
    """Slide 16: ROI comparison table — Manual vs. DATES."""
    slide = _blank(prs)
    set_bg(slide)

    # Header
    add_text(
        slide,
        "ROI: The Math",
        left=Inches(1),
        top=Inches(0.5),
        width=Inches(11.333),
        height=Inches(0.7),
        size=Pt(40),
        color=TEXT_WHITE,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    # Green accent line
    add_accent_line(slide, top=Inches(1.4), color=ACCENT_GREEN)

    # --- Comparison table (6 rows x 3 cols) ---
    rows, cols = 6, 3
    tbl_left = Inches(1.5)
    tbl_top = Inches(1.8)
    tbl_width = Inches(10.3)
    tbl_height = Inches(3.0)

    graphic = slide.shapes.add_table(rows, cols, tbl_left, tbl_top, tbl_width, tbl_height)
    table = graphic.table

    # Column widths
    table.columns[0].width = Inches(2.5)
    table.columns[1].width = Inches(3.9)
    table.columns[2].width = Inches(3.9)

    # Table data
    data = [
        ["", "Manual (Today)", "With DATES"],
        ["Triage time per ticket", "~22 min (triage only)", "~60 sec AI + ~5 min review"],
        ["Monthly triage hours", "~29 hrs (80 tickets)", "~8 hrs (review only)"],
        ["Cost per ticket", "~$13.50 (at $36/hr)", "~$0.003 AI + review time"],
        ["Coverage", "Highs/Criticals only (~30 tickets)", "All severity levels (80+ tickets)"],
        ["Audit trail", "None", "Complete \u2014 every decision logged"],
    ]

    dates_bg = RGBColor(0x14, 0x2E, 0x1E)

    for r in range(rows):
        for c in range(cols):
            cell = table.cell(r, c)
            cell.text = ""

            # Paragraph and run
            p = cell.text_frame.paragraphs[0]
            p.alignment = PP_ALIGN.CENTER
            run = p.add_run()
            run.text = data[r][c]
            run.font.size = Pt(16)
            run.font.name = FONT_MAIN

            if r == 0:
                # Header row
                cell.fill.solid()
                cell.fill.fore_color.rgb = TABLE_HEADER
                run.font.color.rgb = TEXT_WHITE
                run.font.bold = True
            else:
                # Non-header rows: alternating backgrounds
                cell.fill.solid()
                if c == 2:
                    # DATES column: dark green background, green text
                    cell.fill.fore_color.rgb = dates_bg
                    run.font.color.rgb = ACCENT_GREEN
                elif r % 2 == 1:
                    cell.fill.fore_color.rgb = TABLE_ROW_ALT
                else:
                    cell.fill.fore_color.rgb = BG_DARK

                # Text colors for non-DATES columns
                if c == 1:
                    run.font.color.rgb = TEXT_LIGHT
                elif c == 0:
                    run.font.color.rgb = TEXT_WHITE

    # Key framing text
    add_text(
        slide,
        "21 hours/month back to the team.  50+ tickets/month that finally get investigated.  "
        "Full audit trail for compliance.  These aren\u2019t projections \u2014 the system is built and running.",
        left=Inches(1),
        top=Inches(5.0),
        width=Inches(11.333),
        height=Inches(1.2),
        size=Pt(18),
        color=TEXT_LIGHT,
        italic=True,
        align=PP_ALIGN.CENTER,
    )

    add_footer(slide)

    add_notes(
        slide,
        "TIMING: ~2 minutes.\n"
        "Walk through each row \u2014 every number is real, not projected.\n"
        "Triage time: 22 min \u2192 ~6 min (60s AI + 5 min review). 73% reduction.\n"
        "Monthly hours: 29 hrs of triage work becomes 8 hrs of review. "
        "That\u2019s 21 hours/month returned to the team \u2014 for remediation, "
        "proactive security, anything.\n"
        "Coverage: from ~30 high/critical tickets to ALL 80+. The 50 tickets/month "
        "that currently get no investigation now get full AI-powered triage.\n"
        "Audit: compliance teams have been asking for this.\n"
        "Close with the bottom line: these are facts, not forecasts. "
        "The system exists. The math is real.",
    )


def slide_17_already_built(prs):
    """Slide 17: This isn't a prototype — checklist of production features."""
    slide = _blank(prs)
    set_bg(slide)

    # Header
    add_text(
        slide,
        "This Isn\u2019t a Prototype",
        left=Inches(1),
        top=Inches(0.5),
        width=Inches(11.333),
        height=Inches(0.7),
        size=Pt(40),
        color=TEXT_WHITE,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    # Green accent line
    add_accent_line(slide, top=Inches(1.4), color=ACCENT_GREEN)

    # Two-column checklist with green checkmarks
    left_items = [
        "227 automated tests",
        "CrowdStrike integration",
        "VirusTotal integration",
        "Endpoint Central integration",
    ]
    right_items = [
        "Jira, Teams, Email notifications",
        "7-dimension confidence scoring",
        "Built-in analysis quality checks",
        "Docker + AWS deployment ready",
    ]

    start_y = Inches(2.0)
    row_spacing = Inches(0.7)

    for i, text in enumerate(left_items):
        y = start_y + i * row_spacing
        # Checkmark
        add_text(
            slide,
            "\u2713",
            left=Inches(1.2),
            top=y,
            width=Inches(0.5),
            height=Inches(0.4),
            size=Pt(22),
            color=ACCENT_GREEN,
            bold=True,
            align=PP_ALIGN.LEFT,
        )
        # Text
        add_text(
            slide,
            text,
            left=Inches(1.8),
            top=y,
            width=Inches(4.5),
            height=Inches(0.4),
            size=Pt(20),
            color=TEXT_WHITE,
            align=PP_ALIGN.LEFT,
        )

    for i, text in enumerate(right_items):
        y = start_y + i * row_spacing
        # Checkmark
        add_text(
            slide,
            "\u2713",
            left=Inches(7.0),
            top=y,
            width=Inches(0.5),
            height=Inches(0.4),
            size=Pt(22),
            color=ACCENT_GREEN,
            bold=True,
            align=PP_ALIGN.LEFT,
        )
        # Text
        add_text(
            slide,
            text,
            left=Inches(7.6),
            top=y,
            width=Inches(4.5),
            height=Inches(0.4),
            size=Pt(20),
            color=TEXT_WHITE,
            align=PP_ALIGN.LEFT,
        )

    # SPADE callout
    add_text(
        slide,
        "\u2713",
        left=Inches(3.5),
        top=Inches(5.0),
        width=Inches(0.5),
        height=Inches(0.4),
        size=Pt(22),
        color=ACCENT_GREEN,
        bold=True,
        align=PP_ALIGN.LEFT,
    )
    add_text(
        slide,
        "SPADE near-functional \u2014 built on personal time",
        left=Inches(4.1),
        top=Inches(5.0),
        width=Inches(6.0),
        height=Inches(0.4),
        size=Pt(20),
        color=ACCENT_TEAL,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    # Key closing line
    add_text(
        slide,
        "This isn\u2019t a proof of concept. It\u2019s production-grade software \u2014 tested, deployed, and ready to run.",
        left=Inches(1),
        top=Inches(6.2),
        width=Inches(11.333),
        height=Inches(0.5),
        size=Pt(20),
        color=TEXT_LIGHT,
        italic=True,
        align=PP_ALIGN.CENTER,
    )

    add_footer(slide)

    add_notes(
        slide,
        "TIMING: ~1 minute.\n"
        "Don't linger \u2014 just let the checklist convey depth.\n"
        "227 tests signals engineering discipline, not hacking.\n"
        "The integrations list shows this works with the SOC's actual stack.\n"
        "SPADE callout: mention it was built on personal time. "
        "That demonstrates conviction.\n"
        "Close with: 'This is ready for production. Today.'",
    )


# ---------------------------------------------------------------------------
# Slide Builders — BRIDGE + ASK (slides 18-21)
# ---------------------------------------------------------------------------


def slide_18_spade_successor(prs):
    """Slide 18: SPADE — the natural successor to DATES."""
    slide = _blank(prs)
    set_bg(slide)

    # Header
    add_text(
        slide,
        "SPADE: The Natural Successor",
        left=Inches(1),
        top=Inches(0.5),
        width=Inches(11.333),
        height=Inches(0.7),
        size=Pt(40),
        color=TEXT_WHITE,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    # Subtitle
    add_text(
        slide,
        "ServiceDesk Plus Automated Dispatch & Escalation",
        left=Inches(1),
        top=Inches(1.2),
        width=Inches(11.333),
        height=Inches(0.5),
        size=Pt(20),
        color=ACCENT_TEAL,
        italic=True,
        align=PP_ALIGN.LEFT,
    )

    # Teal accent line
    add_accent_line(slide, top=Inches(1.8), left=Inches(1), width=Inches(4))

    # Four bullets
    add_bullets(
        slide,
        [
            "Same proven architecture as DATES, applied to helpdesk operations",
            "Addresses the same bandwidth problem \u2014 helpdesk can\u2019t keep up with low/medium tier volume",
            "Early build demonstrates the platform works across different domains",
            "Designed to work alongside DATES \u2014 sharing context across security and operations",
        ],
        left=Inches(1),
        top=Inches(2.4),
        width=Inches(11.333),
        size=Pt(22),
    )

    # Key line
    add_text(
        slide,
        "Once DATES is in production, SPADE is the logical next deployment.",
        left=Inches(1),
        top=Inches(5.2),
        width=Inches(11.333),
        height=Inches(0.6),
        size=Pt(22),
        color=ACCENT_GREEN,
        bold=True,
        align=PP_ALIGN.CENTER,
    )

    add_footer(slide)

    add_notes(
        slide,
        "TIMING: ~1 minute.\n"
        "Position SPADE as what comes next, not what already exists.\n"
        "The key message: the DATES architecture is designed to be reusable. "
        "SPADE proves that claim.\n"
        "Don\u2019t oversell SPADE \u2014 it\u2019s the future. DATES is what we\u2019re "
        "here to approve today.",
    )


def slide_19_contextual_awareness(prs):
    """Slide 19: Stacking the Deck — cross-system awareness."""
    slide = _blank(prs)
    set_bg(slide)

    # Header
    add_text(
        slide,
        "Stacking the Deck",
        left=Inches(1),
        top=Inches(0.5),
        width=Inches(11.333),
        height=Inches(0.7),
        size=Pt(40),
        color=ACCENT_GOLD,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    # Subheader
    add_text(
        slide,
        "Two systems. One growing brain.",
        left=Inches(1),
        top=Inches(1.3),
        width=Inches(11.333),
        height=Inches(0.5),
        size=Pt(22),
        color=TEXT_LIGHT,
        italic=True,
        align=PP_ALIGN.LEFT,
    )

    # Gold accent line
    add_accent_line(slide, top=Inches(1.9), color=ACCENT_GOLD)

    # --- Two-column insight layout ---

    # Left column: DATES
    add_text(
        slide,
        "DATES",
        left=Inches(1),
        top=Inches(2.3),
        width=Inches(5),
        height=Inches(0.4),
        size=Pt(22),
        color=ACCENT_GREEN,
        bold=True,
        align=PP_ALIGN.LEFT,
    )
    add_text(
        slide,
        "Building deep knowledge of the organization\u2019s security landscape "
        "\u2014 threat patterns, device posture, vulnerability trends, "
        "escalation history",
        left=Inches(1),
        top=Inches(2.9),
        width=Inches(5),
        height=Inches(1.0),
        size=Pt(16),
        color=TEXT_LIGHT,
        align=PP_ALIGN.LEFT,
    )

    # Right column: SPADE
    add_text(
        slide,
        "SPADE",
        left=Inches(7),
        top=Inches(2.3),
        width=Inches(5),
        height=Inches(0.4),
        size=Pt(22),
        color=ACCENT_GREEN,
        bold=True,
        align=PP_ALIGN.LEFT,
    )
    add_text(
        slide,
        "Building deep knowledge of the organization\u2019s operational landscape "
        "\u2014 user issues, device history, ticket patterns, "
        "resolution workflows",
        left=Inches(7),
        top=Inches(2.9),
        width=Inches(5),
        height=Inches(1.0),
        size=Pt(16),
        color=TEXT_LIGHT,
        align=PP_ALIGN.LEFT,
    )

    # Cross-Domain Awareness header
    add_text(
        slide,
        "Cross-Domain Awareness",
        left=Inches(1),
        top=Inches(4.2),
        width=Inches(11.333),
        height=Inches(0.4),
        size=Pt(18),
        color=ACCENT_TEAL,
        bold=True,
        align=PP_ALIGN.CENTER,
    )

    # Three example bullets with ACCENT_GOLD dashes
    add_bullets(
        slide,
        [
            "Security alert fires on a machine SPADE already flagged "
            "\u2014 DATES instantly has context",
            "\u201cSlow computer\u201d ticket arrives \u2014 SPADE sees a malware "
            "detection 2 hours ago. Escalate, don\u2019t troubleshoot.",
            "Recurring patch failures correlate with vulnerability exploits "
            "\u2014 the system connects dots humans miss",
        ],
        left=Inches(1),
        top=Inches(4.7),
        width=Inches(11.333),
        size=Pt(16),
        color=TEXT_WHITE,
        dash_color=ACCENT_GOLD,
    )

    # Closing italic line
    add_text(
        slide,
        "Every EVAA subsystem makes every other subsystem smarter. "
        "This becomes the organization\u2019s institutional memory.",
        left=Inches(1),
        top=Inches(6.5),
        width=Inches(11.333),
        height=Inches(0.5),
        size=Pt(16),
        color=TEXT_LIGHT,
        italic=True,
        align=PP_ALIGN.CENTER,
    )

    add_footer(slide)

    add_notes(
        slide,
        "TIMING: ~2 minutes.\n"
        "This is the 'network effect' slide. Each system makes the others smarter.\n"
        "Walk through each example slowly \u2014 they're concrete and compelling.\n"
        "The 'slow computer + malware' example is the strongest \u2014 it shows how "
        "cross-system awareness prevents wasted work AND catches threats.\n"
        "Close with: this is how you build institutional memory. Not in people's "
        "heads. In the systems.",
    )


def slide_19b_remediation_vision(prs):
    """Slide 19b: The Path to Automated Remediation — DATES as foundation."""
    slide = _blank(prs)
    set_bg(slide)

    # Header
    add_text(
        slide,
        "The Path to Automated Remediation",
        left=Inches(1),
        top=Inches(0.5),
        width=Inches(11.333),
        height=Inches(0.7),
        size=Pt(36),
        color=TEXT_WHITE,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    # Subtitle
    add_text(
        slide,
        "You can\u2019t automate what you don\u2019t understand. DATES builds the understanding.",
        left=Inches(1),
        top=Inches(1.15),
        width=Inches(11.333),
        height=Inches(0.4),
        size=Pt(18),
        color=TEXT_LIGHT,
        italic=True,
        align=PP_ALIGN.LEFT,
    )

    # Gold accent line
    add_accent_line(slide, top=Inches(1.65), color=ACCENT_GOLD)

    # --- Three-phase progression: Observe → Decide → Act ---
    phases = [
        (
            Inches(0.5),
            "Phase 1: Observe",
            "DATES Today",
            ACCENT_GREEN,
            [
                "Every ticket fully investigated",
                "Device posture mapped per incident",
                "Threat patterns tracked over time",
                "Playbook effectiveness measured",
                "Confidence calibrated against analyst feedback",
            ],
        ),
        (
            Inches(4.6),
            "Phase 2: Decide",
            "Growing Intelligence",
            ACCENT_TEAL,
            [
                "Historical pattern matching across all tickets",
                "Asset criticality scores refined by real incidents",
                "False positive identification improves automatically",
                "Escalation accuracy increases with every review",
                "Institutional knowledge captured \u2014 not lost to turnover",
            ],
        ),
        (
            Inches(8.7),
            "Phase 3: Act",
            "Contextual Remediation",
            ACCENT_GOLD,
            [
                "Automated response for high-confidence verdicts",
                "Device isolation, user lockout, patch deployment",
                "Context-aware \u2014 knows the device, the user, the risk",
                "Human approval for anything below confidence threshold",
                "Full audit trail for every automated action",
            ],
        ),
    ]

    phase_w = Inches(3.8)
    phase_h = Inches(4.0)
    phase_y = Inches(2.1)

    for x, title, subtitle, color, items in phases:
        box = slide.shapes.add_shape(
            MSO_SHAPE.ROUNDED_RECTANGLE, x, phase_y, phase_w, phase_h,
        )
        box.fill.solid()
        box.fill.fore_color.rgb = BG_SECTION
        box.line.color.rgb = color
        box.line.width = Pt(2)

        tf = box.text_frame
        tf.word_wrap = True
        tf.auto_size = None

        # Phase title
        p_title = tf.paragraphs[0]
        p_title.alignment = PP_ALIGN.LEFT
        p_title.space_after = Pt(2)
        run_t = p_title.add_run()
        run_t.text = title
        run_t.font.size = Pt(18)
        run_t.font.color.rgb = color
        run_t.font.bold = True
        run_t.font.name = FONT_MAIN

        # Phase subtitle
        p_sub = tf.add_paragraph()
        p_sub.alignment = PP_ALIGN.LEFT
        p_sub.space_after = Pt(10)
        run_s = p_sub.add_run()
        run_s.text = subtitle
        run_s.font.size = Pt(13)
        run_s.font.color.rgb = TEXT_LIGHT
        run_s.font.italic = True
        run_s.font.name = FONT_MAIN

        # Bullet items
        for item in items:
            p_item = tf.add_paragraph()
            p_item.alignment = PP_ALIGN.LEFT
            p_item.space_before = Pt(4)

            dash = p_item.add_run()
            dash.text = "\u2014 "
            dash.font.size = Pt(11)
            dash.font.color.rgb = color
            dash.font.name = FONT_MAIN

            run_item = p_item.add_run()
            run_item.text = item
            run_item.font.size = Pt(11)
            run_item.font.color.rgb = TEXT_WHITE
            run_item.font.name = FONT_MAIN

    # Arrow connectors between phases
    arrow_y = Inches(4.0)
    arrow_h = Pt(3)
    arrow_positions = [
        (Inches(0.5) + phase_w + Inches(0.1), Inches(4.6) - Inches(0.5) - phase_w - Inches(0.1)),
        (Inches(4.6) + phase_w + Inches(0.1), Inches(8.7) - Inches(4.6) - phase_w - Inches(0.1)),
    ]
    for ax, aw in arrow_positions:
        arrow = slide.shapes.add_shape(
            MSO_SHAPE.RECTANGLE, ax, arrow_y, aw, arrow_h,
        )
        arrow.fill.solid()
        arrow.fill.fore_color.rgb = ACCENT_GOLD
        arrow.line.fill.background()

    # Bottom line
    add_text(
        slide,
        "DATES isn\u2019t just a triage tool \u2014 it\u2019s the foundation for truly "
        "intelligent, context-aware automated remediation.",
        left=Inches(1),
        top=Inches(6.4),
        width=Inches(11.333),
        height=Inches(0.6),
        size=Pt(18),
        color=ACCENT_GOLD,
        bold=True,
        align=PP_ALIGN.CENTER,
    )

    add_footer(slide)

    add_notes(
        slide,
        "TIMING: ~2 minutes.\n"
        "This is the vision slide. The key insight: you cannot safely automate "
        "remediation without first building deep contextual understanding.\n\n"
        "Phase 1 (green, today): DATES is already doing this. Every ticket is "
        "fully investigated, device posture is mapped, patterns are tracked, "
        "and confidence is calibrated against real analyst feedback.\n\n"
        "Phase 2 (teal, growing): As DATES processes more tickets, it builds "
        "institutional knowledge. Pattern matching improves. False positive "
        "detection improves. The system learns what\u2019s normal for the organization.\n\n"
        "Phase 3 (gold, future): Once confidence is proven and the knowledge "
        "base is deep enough, DATES can begin taking action \u2014 isolating devices, "
        "locking accounts, deploying patches \u2014 but ONLY when confidence is high "
        "and ALWAYS with a full audit trail.\n\n"
        "Key point: most organizations try to jump straight to Phase 3 and fail "
        "because the system doesn\u2019t understand context. DATES builds that context "
        "from day one. Every ticket it triages makes the future remediation "
        "engine smarter.\n\n"
        "Close with: DATES isn\u2019t just solving today\u2019s problem. It\u2019s building "
        "the foundation for where security operations needs to go.",
    )


def slide_20_proposal(prs):
    """Slide 20: The Proposal — two clear asks (DATES first, department second)."""
    slide = _blank(prs)
    set_bg(slide)

    # Header
    add_text(
        slide,
        "The Proposal",
        left=Inches(1),
        top=Inches(0.5),
        width=Inches(11.333),
        height=Inches(0.8),
        size=Pt(44),
        color=TEXT_WHITE,
        bold=True,
        align=PP_ALIGN.LEFT,
    )

    # Teal accent line
    add_accent_line(slide, top=Inches(1.5), color=ACCENT_TEAL)

    # --- Ask 1 box: Deploy DATES ---
    ask1 = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE,
        Inches(1.5), Inches(2.2), Inches(10.3), Inches(1.3),
    )
    ask1.fill.solid()
    ask1.fill.fore_color.rgb = BG_SECTION
    ask1.line.color.rgb = ACCENT_TEAL
    ask1.line.width = Pt(2)

    tf1 = ask1.text_frame
    tf1.word_wrap = True
    tf1.auto_size = None

    # First paragraph: number + title
    p1_title = tf1.paragraphs[0]
    p1_title.alignment = PP_ALIGN.LEFT

    run_num1 = p1_title.add_run()
    run_num1.text = "1   "
    run_num1.font.size = Pt(28)
    run_num1.font.color.rgb = ACCENT_TEAL
    run_num1.font.bold = True
    run_num1.font.name = FONT_MAIN

    run_title1 = p1_title.add_run()
    run_title1.text = "Deploy DATES into production"
    run_title1.font.size = Pt(26)
    run_title1.font.color.rgb = TEXT_WHITE
    run_title1.font.bold = True
    run_title1.font.name = FONT_MAIN

    # Second paragraph: description
    p1_desc = tf1.add_paragraph()
    p1_desc.alignment = PP_ALIGN.LEFT
    run_desc1 = p1_desc.add_run()
    run_desc1.text = "      Integrate into the live security workflow alongside Defendify"
    run_desc1.font.size = Pt(16)
    run_desc1.font.color.rgb = TEXT_LIGHT
    run_desc1.font.name = FONT_MAIN

    # --- Ask 2 box: Establish AI Automation ---
    ask2 = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE,
        Inches(1.5), Inches(3.8), Inches(10.3), Inches(1.3),
    )
    ask2.fill.solid()
    ask2.fill.fore_color.rgb = BG_SECTION
    ask2.line.color.rgb = ACCENT_TEAL
    ask2.line.width = Pt(2)

    tf2 = ask2.text_frame
    tf2.word_wrap = True
    tf2.auto_size = None

    # First paragraph: number + title
    p2_title = tf2.paragraphs[0]
    p2_title.alignment = PP_ALIGN.LEFT

    run_num2 = p2_title.add_run()
    run_num2.text = "2   "
    run_num2.font.size = Pt(28)
    run_num2.font.color.rgb = ACCENT_TEAL
    run_num2.font.bold = True
    run_num2.font.name = FONT_MAIN

    run_title2 = p2_title.add_run()
    run_title2.text = "Establish AI Automation as a function"
    run_title2.font.size = Pt(26)
    run_title2.font.color.rgb = TEXT_WHITE
    run_title2.font.bold = True
    run_title2.font.name = FONT_MAIN

    # Second paragraph: description
    p2_desc = tf2.add_paragraph()
    p2_desc.alignment = PP_ALIGN.LEFT
    run_desc2 = p2_desc.add_run()
    run_desc2.text = "      Dedicated ownership of DATES operations and SPADE development"
    run_desc2.font.size = Pt(16)
    run_desc2.font.color.rgb = TEXT_LIGHT
    run_desc2.font.name = FONT_MAIN

    # --- Four supporting bullets ---
    add_bullets(
        slide,
        [
            "DATES is production-ready \u2014 227 tests, full Docker and AWS deployment",
            "Immediate impact \u2014 extends full investigation coverage to all severity levels",
            "SPADE ready to follow once DATES proves value in production",
            "Minimal risk \u2014 enhances the existing Defendify workflow, doesn\u2019t replace it",
        ],
        left=Inches(1.5),
        top=Inches(5.4),
        width=Inches(10.3),
        size=Pt(16),
        color=TEXT_LIGHT,
    )

    add_footer(slide)

    add_notes(
        slide,
        "TIMING: ~1.5 minutes.\n"
        "Two clear asks. Don't rush them.\n"
        "Ask 1 is the primary: deploy DATES into the live security workflow. "
        "It\u2019s production-ready. It integrates alongside Defendify to extend "
        "what the platform already does well.\n"
        "Ask 2 is secondary: establish dedicated ownership. Without a function, "
        "this stays a side project.\n"
        "Supporting points: 227 tests, Docker + AWS, immediate impact on "
        "coverage. And minimal risk \u2014 it enhances, doesn\u2019t replace.",
    )


def slide_21_closing(prs):
    """Slide 21: Closing — quote + call to action."""
    slide = _blank(prs)
    set_bg(slide)

    # Main quote — centered, large, italic
    add_text(
        slide,
        "\u201cWe have the talent.\n"
        "Now we have the force multiplier.\n"
        "EVAA changes the odds.\u201d",
        left=Inches(1),
        top=Inches(1.8),
        width=Inches(11.333),
        height=Inches(2.5),
        size=Pt(36),
        color=TEXT_WHITE,
        italic=True,
        align=PP_ALIGN.CENTER,
        anchor=MSO_ANCHOR.MIDDLE,
    )

    # Narrower ACCENT_GOLD accent line
    add_accent_line(
        slide,
        top=Inches(4.5),
        color=ACCENT_GOLD,
        left=Inches(4),
        width=Inches(5.333),
    )

    # Closing line
    add_text(
        slide,
        "The deck is built. Time to play it.",
        left=Inches(1),
        top=Inches(5.0),
        width=Inches(11.333),
        height=Inches(0.6),
        size=Pt(32),
        color=ACCENT_GOLD,
        bold=True,
        align=PP_ALIGN.CENTER,
    )

    # Contact footer (replaces regular footer)
    add_text(
        slide,
        "Jay Lane   |   DATES Portfolio",
        left=Inches(1),
        top=Inches(6.5),
        width=Inches(11.333),
        height=Inches(0.35),
        size=Pt(14),
        color=TEXT_DIM,
        align=PP_ALIGN.CENTER,
    )

    # NO regular footer — intentionally omitted

    add_notes(
        slide,
        "TIMING: ~30 seconds.\n"
        "Don't explain this slide. Let the quote sit.\n"
        "Read it aloud once, slowly. The framing is positive \u2014 we have "
        "great people, and now they have a powerful tool to amplify their work.\n"
        "Then: 'The deck is built. Time to play it.'\n"
        "Pause. Make eye contact.\n"
        "Then: 'Questions?'\n"
        "That's it. Don't add anything. End strong.",
    )


# ---------------------------------------------------------------------------
# Build entry-point
# ---------------------------------------------------------------------------


def build():
    prs = Presentation()
    prs.slide_width = SLIDE_W
    prs.slide_height = SLIDE_H

    slide_01_title(prs)
    slide_02_scale_problem(prs)
    slide_03_better_together(prs)
    slide_04_operational_gap(prs)
    slide_05_introducing_dates(prs)
    slide_05b_before_dates(prs)
    slide_05c_after_dates(prs)
    slide_06_pipeline(prs)
    slide_07_architecture(prs)
    slide_08_infrastructure(prs)
    slide_09_ai_engine(prs)
    slide_10_data_sources(prs)
    slide_11_context_compression(prs)
    slide_12_guardrails(prs)
    slide_13_stateful(prs)
    slide_14_communication(prs)
    slide_15_demo(prs)
    slide_15b_cost_breakdown(prs)
    slide_16_roi(prs)
    slide_17_already_built(prs)
    slide_18_spade_successor(prs)
    slide_19_contextual_awareness(prs)
    slide_19b_remediation_vision(prs)
    slide_20_proposal(prs)
    slide_21_closing(prs)

    out = "presentations/dates-of-spade.pptx"
    prs.save(out)
    print(f"Saved -> {out}  ({len(prs.slides)} slides)")


if __name__ == "__main__":
    build()
