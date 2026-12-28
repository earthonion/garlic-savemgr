package com.garlicsaves.savemgr

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.withStyle
import org.commonmark.ext.gfm.strikethrough.Strikethrough
import org.commonmark.ext.gfm.strikethrough.StrikethroughExtension
import org.commonmark.node.*
import org.commonmark.parser.Parser
import java.net.URI

private val markdown = Parser.builder().extensions(listOf(StrikethroughExtension.create())).build()
private val codeStyle = SpanStyle(fontFamily = FontFamily.Monospace, color = Color(0xffc5c1ff))
private val linkStyle = SpanStyle(color = Color(0xffada7ff), textDecoration = TextDecoration.Underline)

internal data class Description(val text: AnnotatedString, val links: List<String>)

internal fun formatDescription(source: String, preview: Boolean): Description {
    val links = mutableListOf<String>()
    val numbers = mutableMapOf<OrderedList, Int>()
    if (source.length > 32000) return Description(AnnotatedString(source), emptyList())
    val text = buildAnnotatedString {
        fun line() {
            if (length > 0) append(if (preview) " " else "\n")
        }

        fun render(node: Node, depth: Int) {
            if (depth > 64) return
            fun children() {
                var child = node.firstChild
                while (child != null) {
                    render(child, depth + 1)
                    child = child.next
                }
            }
            when (node) {
                is Text -> append(node.literal)
                is SoftLineBreak, is HardLineBreak -> append(if (preview) " " else "\n")
                is Paragraph -> {
                    if (node.parent !is ListItem || node.previous != null) line()
                    children()
                }
                is Heading -> { line(); withStyle(SpanStyle(fontWeight = FontWeight.Bold)) { children() } }
                is StrongEmphasis -> withStyle(SpanStyle(fontWeight = FontWeight.Bold)) { children() }
                is Emphasis -> withStyle(SpanStyle(fontStyle = FontStyle.Italic)) { children() }
                is Strikethrough -> withStyle(SpanStyle(textDecoration = TextDecoration.LineThrough)) { children() }
                is Code -> withStyle(codeStyle) { append(node.literal) }
                is FencedCodeBlock -> { line(); withStyle(codeStyle) { append(node.literal.trimEnd()) } }
                is IndentedCodeBlock -> { line(); withStyle(codeStyle) { append(node.literal.trimEnd()) } }
                is BlockQuote -> { line(); append("❯ "); withStyle(SpanStyle(fontStyle = FontStyle.Italic)) { children() } }
                is ListItem -> {
                    line()
                    val parent = node.parent
                    if (parent is OrderedList) {
                        val index = numbers.getOrPut(parent) { parent.startNumber }
                        numbers[parent] = index + 1
                        append("$index. ")
                    } else append("• ")
                    children()
                }
                is Link -> {
                    val uri = runCatching { URI(node.destination) }.getOrNull()
                    if (uri != null && uri.scheme?.lowercase() in listOf("http", "https") && uri.host != null && uri.userInfo == null) {
                        links.add(node.destination)
                        withStyle(linkStyle) { children() }
                    } else children()
                }
                // Keep image alt text and literal HTML. Descriptions cannot load remote resources.
                is HtmlInline -> append(node.literal)
                is HtmlBlock -> { line(); append(node.literal.trimEnd()) }
                is ThematicBreak -> { line(); append("―") }
                else -> children()
            }
        }
        render(markdown.parse(source), 0)
    }
    return Description(text, links.distinct())
}
