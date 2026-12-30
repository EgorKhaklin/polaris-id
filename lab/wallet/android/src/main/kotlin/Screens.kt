// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package org.polarisid.lab.wallet

import android.app.Activity
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.view.Gravity
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.view.WindowInsets
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject

/** Draws a [Screen] with the platform's own views: what can be read scrolls, what can be pressed stays at the foot. */
class Screens(private val activity: Activity) {
    interface Actions {
        fun share(digest: String)
        fun decline()
        fun close()
        fun goOn(address: String)

        /** The person wants a finger or a face to open the IDs too, or no longer. */
        fun finger(on: Boolean)

        /** The person lets web pages ask for the IDs through the phone, or no longer. */
        fun pages(on: Boolean)
    }

    private lateinit var body: LinearLayout
    private lateinit var foot: LinearLayout

    fun show(screen: Screen, actions: Actions) {
        body = column()
        foot = column()
        when (screen) {
            is Screen.Home -> home(screen, actions)
            is Screen.Working -> working(R.string.working)
            is Screen.Ask -> ask(screen, actions)
            is Screen.Refusal -> refusal(screen, actions)
            is Screen.Over -> over(screen, actions)
        }
        val root = column().apply {
            id = R.id.screen
            setPadding(dp(20), dp(12), dp(20), dp(12))
            val scroll = ScrollView(activity).apply { addView(body) }
            addView(scroll, LinearLayout.LayoutParams(MATCH_PARENT, 0, 1f))
            addView(more(scroll))
            addView(foot)
            // A touch that passed through another app's window does not count.
            filterTouchesWhenObscured = true
            setOnApplyWindowInsetsListener { view, insets ->
                val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
                view.setPadding(dp(20) + bars.left, dp(12) + bars.top, dp(20) + bars.right, dp(12) + bars.bottom)
                WindowInsets.CONSUMED
            }
        }
        activity.setContentView(root)
    }

    /** Says that something stands below the edge, as long as something does. */
    private fun more(scroll: ScrollView) = TextView(activity).apply {
        id = R.id.more
        text = activity.getString(R.string.more)
        gravity = Gravity.CENTER
        textSize = 14f
        setTextColor(activity.getColor(R.color.warn))
        visibility = View.INVISIBLE
        val look = { visibility = if (scroll.canScrollVertically(1)) View.VISIBLE else View.INVISIBLE }
        scroll.setOnScrollChangeListener { _, _, _, _, _ -> look() }
        scroll.addOnLayoutChangeListener { _, _, _, _, _, _, _, _, _ -> look() }
    }

    private fun home(screen: Screen.Home, actions: Actions) {
        title(text(R.string.home_title))
        if (screen.types.isEmpty()) line(text(R.string.home_empty))
        for (type in screen.types) card { line(Words.type(type), size = 18f, bold = true) }
        card {
            switch(R.id.finger, text(R.string.finger), screen.finger, actions::finger)
            small(text(R.string.finger_note))
            small(text(R.string.finger_counts))
        }
        card {
            switch(R.id.pages, text(R.string.pages), screen.pages, actions::pages)
            small(text(R.string.pages_note))
            small(text(R.string.pages_off))
        }
        small(text(R.string.home_note))
    }

    private fun working(words: Int) {
        body.gravity = Gravity.CENTER_HORIZONTAL
        body.addView(ProgressBar(activity), space(top = 96))
        line(text(words)).gravity = Gravity.CENTER
    }

    private fun ask(screen: Screen.Ask, actions: Actions) {
        title(text(R.string.ask_title, Words.verifier(screen.view)))
        val unnamed = screen.view["verifier"] !is JsonObject
        if (unnamed) line(text(R.string.ask_unnamed), color = R.color.warn) else Words.hosts(screen.view).takeIf { it.isNotEmpty() }?.let { small(text(R.string.ask_from, it)) }
        (screen.view.text("origin") ?: screen.view.text("response_host"))?.let { small(text(R.string.ask_goes_to, it)) }
        for (credential in (screen.view["credentials"] as JsonArray).map { it as JsonObject }) card {
            line(Words.type(credential.text("type").orEmpty()), size = 18f, bold = true)
            heading(text(R.string.ask_asked))
            val asked = Words.asked(credential)
            if (asked.isEmpty()) line(text(R.string.ask_nothing))
            asked.forEach(::claim)
            val beside = Words.beside(credential)
            if (beside.isNotEmpty()) {
                heading(text(R.string.ask_beside))
                small(text(R.string.ask_beside_note))
                beside.forEach(::claim)
            }
            val technical = Words.technical(credential)
            if (technical.isNotEmpty()) small(text(R.string.ask_technical, technical.joinToString(", ")))
        }
        button(R.id.share, text(R.string.share), strong = true) {
            waiting(R.string.sharing)
            actions.share(screen.digest)
        }
        button(R.id.decline, text(R.string.decline)) {
            waiting(R.string.working)
            actions.decline()
        }
    }

    private fun refusal(screen: Screen.Refusal, actions: Actions) {
        title(text(R.string.refused_title), warn = true)
        line(text(Words.refusal(screen.code, screen.picked)))
        card {
            line(text(R.string.refused_safe), bold = true)
            screen.view?.let { line(text(R.string.refused_from, Words.verifier(it))) }
            if (screen.view?.get("verifier") !is JsonObject) line(text(R.string.refused_unproven))
            if (screen.view != null) line(text(R.string.refused_close))
        }
        small(text(R.string.refused_code, screen.code))
        button(R.id.close, text(R.string.close), strong = true) { actions.close() }
    }

    private fun over(screen: Screen.Over, actions: Actions) {
        val (head, note) = when (screen.end) {
            End.SHARED -> R.string.over_shared to R.string.over_shared_note
            End.DECLINED -> R.string.over_declined to
                (if (screen.code == null) R.string.over_declined_note else R.string.over_declined_untold_note)
            End.NOTHING_SENT -> R.string.over_nothing to Words.nothingSent(screen.code)
            End.UNCERTAIN -> R.string.over_uncertain to R.string.over_uncertain_note
        }
        title(text(head), warn = screen.end == End.UNCERTAIN)
        line(text(note))
        screen.code?.let { small(text(R.string.refused_code, it)) }
        // The address comes from the verifier's reply, so the person sees its host before going there.
        screen.next?.let { next ->
            button(R.id.go_on, text(R.string.go_on, Uri.parse(next).host.orEmpty()), strong = true) { actions.goOn(next) }
        }
        button(R.id.close, text(R.string.close), strong = screen.next == null) { actions.close() }
    }

    /** After a press the buttons are gone, so no second press can follow. */
    private fun waiting(words: Int) {
        foot.removeAllViews()
        foot.addView(TextView(activity).apply {
            text = activity.getString(words)
            gravity = Gravity.CENTER
            textSize = 16f
            setTextColor(activity.getColor(R.color.quiet))
        }, space(top = 16, bottom = 16))
    }

    // ------------------------------------------------------------------ the few pieces every screen is made of

    private var into: LinearLayout? = null

    private fun put(view: View, top: Int = 8) {
        (into ?: body).addView(view, space(top))
    }

    private fun card(content: () -> Unit) {
        val card = column().apply {
            setPadding(dp(16), dp(8), dp(16), dp(16))
            background = GradientDrawable().apply {
                cornerRadius = dp(14).toFloat()
                setColor(activity.getColor(R.color.card))
                setStroke(dp(1), activity.getColor(R.color.line))
            }
        }
        body.addView(card, space(top = 16))
        into = card
        content()
        into = null
    }

    private fun claim(line: Words.Line) {
        line(line.label, size = 14f, color = R.color.quiet, top = 10)
        line(line.value, size = 18f, top = 0)
        if (line.kept) line(text(R.string.ask_keeps), size = 14f, color = R.color.warn, top = 0)
    }

    private fun title(words: String, warn: Boolean = false) {
        line(words, size = 28f, bold = true, color = if (warn) R.color.warn else R.color.ink, top = 24).apply {
            id = R.id.title
            isAccessibilityHeading = true
        }
    }

    private fun heading(words: String) {
        line(words, size = 14f, bold = true, top = 16).isAccessibilityHeading = true
    }

    private fun small(words: String) = line(words, size = 14f, color = R.color.quiet, top = 6)

    private fun line(words: String, size: Float = 16f, bold: Boolean = false, color: Int = R.color.ink, top: Int = 8): TextView {
        val view = TextView(activity).apply {
            text = words
            textSize = size
            if (bold) typeface = Typeface.DEFAULT_BOLD
            setTextColor(activity.getColor(color))
            setLineSpacing(0f, 1.15f)
        }
        put(view, top)
        return view
    }

    /** A press only asks. The switch shows what holds, so it moves when the screen is drawn anew. */
    private fun switch(name: Int, words: String, on: Boolean, press: (Boolean) -> Unit) = put(Switch(activity).apply {
        id = name
        text = words
        textSize = 18f
        minHeight = dp(54)
        filterTouchesWhenObscured = true
        // Android would put an old position back by itself, and that counts as a press.
        isSaveEnabled = false
        setTextColor(activity.getColor(R.color.ink))
        isChecked = on
        setOnCheckedChangeListener { _, wanted ->
            isChecked = on
            press(wanted)
        }
    })

    private fun button(name: Int, words: String, strong: Boolean = false, press: () -> Unit) {
        foot.addView(Button(activity).apply {
            id = name
            text = words
            isAllCaps = false
            textSize = 17f
            minHeight = dp(54)
            stateListAnimator = null
            filterTouchesWhenObscured = true
            setTextColor(activity.getColor(if (strong) R.color.on_action else R.color.ink))
            background = GradientDrawable().apply {
                cornerRadius = dp(14).toFloat()
                setColor(activity.getColor(if (strong) R.color.action else R.color.ground))
                if (!strong) setStroke(dp(1), activity.getColor(R.color.line))
            }
            setOnClickListener { press() }
        }, space(top = 10))
    }

    private fun text(name: Int, vararg parts: Any) = activity.getString(name, *parts)
    private fun column() = LinearLayout(activity).apply { orientation = LinearLayout.VERTICAL }
    private fun space(top: Int, bottom: Int = 0) = LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply { setMargins(0, dp(top), 0, dp(bottom)) }
    private fun dp(value: Int) = (value * activity.resources.displayMetrics.density).toInt()
}
