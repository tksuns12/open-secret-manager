// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
package org.opensecretmanager.app

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonColors
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathFillType
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.opensecretmanager.vault.ItemKind

/**
 * The sculpted terracotta tray and diagonal porcelain key (Icon D), matching
 * Desktop, Browser Extension, and iOS. When [tint] is passed (for quiet empty
 * states), draws a monochrome silhouette instead of the full-color clay mark.
 */
@Composable
fun BrandMark(size: Dp, tint: Color? = null) {
    Canvas(Modifier.size(size).clearAndSetSemantics { }) {
        val s = this.size.minDimension
        val unit = s / 2048f

        if (tint != null) {
            // Monochrome outline tray + diagonal key for quiet empty states.
            drawRoundRect(
                color = tint.copy(alpha = 0.24f),
                topLeft = Offset(unit * 80f, unit * 80f),
                size = Size(s - unit * 160f, s - unit * 160f),
                cornerRadius = CornerRadius(unit * 400f),
                style = Stroke(width = (unit * 90f).coerceAtLeast(1.4f)),
            )
            withTransform({
                translate(s * 0.514f, s * 0.496f)
                rotate(-45f, Offset.Zero)
                scale(1.16f, 1.16f, Offset.Zero)
                translate(-unit * 1034f, -unit * 1052f)
            }) {
                drawKeySilhouette(unit, tint)
            }
            return@Canvas
        }

        // Outer terracotta rim
        drawRoundRect(
            brush = Brush.linearGradient(
                colors = listOf(Color(0xFFD57D5E), Color(0xFFC36849), Color(0xFFA54E32)),
                start = Offset(s * 0.12f, s * 0.06f),
                end = Offset(s * 0.88f, s * 0.94f),
            ),
            topLeft = Offset.Zero,
            size = Size(s, s),
            cornerRadius = CornerRadius(unit * 460f),
        )
        // Recessed inner clay dish
        val inset = unit * 112f
        val dishSize = s - inset * 2f
        drawRoundRect(
            brush = Brush.linearGradient(
                colors = listOf(Color(0xFFAF573A), Color(0xFFC36849), Color(0xFFD17758)),
                start = Offset(s * 0.16f, s * 0.12f),
                end = Offset(s * 0.86f, s * 0.90f),
            ),
            topLeft = Offset(inset, inset),
            size = Size(dishSize, dishSize),
            cornerRadius = CornerRadius(unit * 356f),
        )
        // Subtle bevel highlight on dish rim
        drawRoundRect(
            brush = Brush.linearGradient(
                colors = listOf(Color(0x9EF2AC92), Color.Transparent, Color(0x847C331C)),
                start = Offset(s * 0.10f, s * 0.08f),
                end = Offset(s * 0.90f, s * 0.92f),
            ),
            topLeft = Offset(inset, inset),
            size = Size(dishSize, dishSize),
            cornerRadius = CornerRadius(unit * 356f),
            style = Stroke(width = (unit * 28f).coerceAtLeast(1f)),
        )
        // Diagonal porcelain key + soft grounded shadow
        withTransform({
            translate(s * 0.514f, s * 0.496f)
            rotate(-45f, Offset.Zero)
            scale(1.22f, 1.22f, Offset.Zero)
            translate(-unit * 1034f, -unit * 1052f)
        }) {
            withTransform({ translate(unit * 18f, unit * 36f) }) {
                drawKeySilhouette(unit, Color(0x4D5B1F0D))
            }
            drawKeySilhouette(
                unit = unit,
                color = Color(0xFFF7F5F0),
                brush = Brush.linearGradient(
                    colors = listOf(Color(0xFFFFFFFF), Color(0xFFF7F5F0), Color(0xFFE5E0D7)),
                    start = Offset(unit * 560f, unit * 820f),
                    end = Offset(unit * 1480f, unit * 1280f),
                ),
            )
        }
    }
}

private fun androidx.compose.ui.graphics.drawscope.DrawScope.drawKeySilhouette(
    unit: Float,
    color: Color,
    brush: Brush? = null,
) {
    // Bow ring with punched keyhole (even-odd)
    val bow = Path().apply {
        fillType = PathFillType.EvenOdd
        addOval(Rect(unit * 444f, unit * 778f, unit * 936f, unit * 1270f))
        addOval(Rect(unit * 572f, unit * 906f, unit * 808f, unit * 1142f))
    }
    if (brush != null) drawPath(bow, brush) else drawPath(bow, color)
    // Stem
    val stemTop = Offset(unit * 854f, unit * 952f)
    val stemSize = Size(unit * 698f, unit * 144f)
    if (brush != null) {
        drawRoundRect(brush, stemTop, stemSize, CornerRadius(unit * 72f))
        drawRoundRect(brush, Offset(unit * 1372f, unit * 1028f), Size(unit * 128f, unit * 222f), CornerRadius(unit * 40f))
        drawRoundRect(brush, Offset(unit * 1194f, unit * 1028f), Size(unit * 118f, unit * 168f), CornerRadius(unit * 38f))
    } else {
        drawRoundRect(color, stemTop, stemSize, CornerRadius(unit * 72f))
        drawRoundRect(color, Offset(unit * 1372f, unit * 1028f), Size(unit * 128f, unit * 222f), CornerRadius(unit * 40f))
        drawRoundRect(color, Offset(unit * 1194f, unit * 1028f), Size(unit * 118f, unit * 168f), CornerRadius(unit * 38f))
    }
}

/** Crisp drawn search glass icon (zero icon-pack dependency). */
@Composable
fun SearchGlyph(size: Dp = 18.dp, tint: Color = MaterialTheme.colorScheme.onSurfaceVariant) {
    Canvas(Modifier.size(size).clearAndSetSemantics { }) {
        val stroke = this.size.minDimension * 0.11f
        val r = this.size.minDimension * 0.3f
        val center = Offset(this.size.width * 0.43f, this.size.height * 0.43f)
        drawCircle(tint, radius = r, center = center, style = Stroke(width = stroke))
        drawLine(
            color = tint,
            start = Offset(center.x + r * 0.72f, center.y + r * 0.72f),
            end = Offset(this.size.width * 0.86f, this.size.height * 0.86f),
            strokeWidth = stroke,
            cap = StrokeCap.Round,
        )
    }
}

/** Crisp drawn die icon for the Password Generator button (zero icon-pack dependency). */
@Composable
fun DiceGlyph(size: Dp = 20.dp, tint: Color = MaterialTheme.colorScheme.onSurfaceVariant) {
    Canvas(Modifier.size(size).clearAndSetSemantics { }) {
        val s = this.size.minDimension
        val stroke = (s * 0.095f).coerceAtLeast(1.4f)
        val inset = s * 0.12f
        val box = s - inset * 2f
        drawRoundRect(
            color = tint,
            topLeft = Offset(inset, inset),
            size = Size(box, box),
            cornerRadius = CornerRadius(s * 0.2f),
            style = Stroke(width = stroke),
        )
        val pip = s * 0.07f
        val lo = s * 0.33f
        val mid = s * 0.5f
        val hi = s * 0.67f
        drawCircle(tint, pip, Offset(lo, lo))
        drawCircle(tint, pip, Offset(hi, lo))
        drawCircle(tint, pip, Offset(mid, mid))
        drawCircle(tint, pip, Offset(lo, hi))
        drawCircle(tint, pip, Offset(hi, hi))
    }
}

/** An item's mark in a list: curated mineral pigment with vector icon or monogram. */
@Composable
fun ItemAvatar(title: String, kind: ItemKind, size: Dp = 44.dp) {
    val (tint, ink) = avatarColors(title, kind)
    val shape = RoundedCornerShape(size * 0.26f)
    Box(
        Modifier
            .size(size)
            .background(tint, shape)
            .border(1.dp, MaterialTheme.osm.avatarRing, shape),
        contentAlignment = Alignment.Center,
    ) {
        when (kind) {
            ItemKind.CARD -> {
                Canvas(Modifier.size(size * 0.48f).clearAndSetSemantics { }) {
                    val w = this.size.width
                    val h = this.size.height
                    val stroke = (w * 0.1f).coerceAtLeast(1.4f)
                    drawRoundRect(
                        color = ink,
                        topLeft = Offset(w * 0.06f, h * 0.18f),
                        size = Size(w * 0.88f, h * 0.64f),
                        cornerRadius = CornerRadius(w * 0.14f),
                        style = Stroke(width = stroke),
                    )
                    drawLine(
                        color = ink,
                        start = Offset(w * 0.06f, h * 0.4f),
                        end = Offset(w * 0.94f, h * 0.4f),
                        strokeWidth = stroke,
                    )
                    drawLine(
                        color = ink,
                        start = Offset(w * 0.22f, h * 0.62f),
                        end = Offset(w * 0.48f, h * 0.62f),
                        strokeWidth = stroke,
                        cap = StrokeCap.Round,
                    )
                }
            }
            ItemKind.SECURE_NOTE -> {
                Canvas(Modifier.size(size * 0.46f).clearAndSetSemantics { }) {
                    val w = this.size.width
                    val h = this.size.height
                    val stroke = (w * 0.1f).coerceAtLeast(1.4f)
                    drawRoundRect(
                        color = ink,
                        topLeft = Offset(w * 0.16f, h * 0.08f),
                        size = Size(w * 0.68f, h * 0.84f),
                        cornerRadius = CornerRadius(w * 0.14f),
                        style = Stroke(width = stroke),
                    )
                    drawLine(ink, Offset(w * 0.32f, h * 0.36f), Offset(w * 0.68f, h * 0.36f), stroke, StrokeCap.Round)
                    drawLine(ink, Offset(w * 0.32f, h * 0.54f), Offset(w * 0.68f, h * 0.54f), stroke, StrokeCap.Round)
                    drawLine(ink, Offset(w * 0.32f, h * 0.72f), Offset(w * 0.56f, h * 0.72f), stroke, StrokeCap.Round)
                }
            }
            else -> {
                val mark = title.trim().firstOrNull()?.uppercaseChar()?.toString() ?: "•"
                // Decoration: the row's text already says what the item is.
                Text(
                    mark,
                    color = ink,
                    fontWeight = FontWeight.Bold,
                    fontSize = (size.value * 0.42f).sp,
                    modifier = Modifier.clearAndSetSemantics { },
                )
            }
        }
    }
}

/** Circular semantic amber attention badge cleanly separated from Brand Terracotta. */
@Composable
fun AttentionBadge(description: String, tag: String) {
    Box(
        modifier = Modifier
            .size(20.dp)
            .background(MaterialTheme.osm.attentionBadge, CircleShape)
            .semantics { contentDescription = description }
            .testTag(tag),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            "!",
            color = MaterialTheme.osm.onAttentionBadge,
            fontWeight = FontWeight.ExtraBold,
            fontSize = 11.5.sp,
            modifier = Modifier.clearAndSetSemantics { },
        )
    }
}

/** Small live sync status indicator dot. */
@Composable
fun StatusDot(color: Color, size: Dp = 8.dp) {
    Box(
        Modifier
            .size(size)
            .background(color, CircleShape)
            .clearAndSetSemantics { },
    )
}

/** Architectural subtle tag chip in item detail (matching Desktop & Extension). */
@Composable
fun TagPill(tag: String) {
    Surface(
        shape = RoundedCornerShape(6.dp),
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Text(
            "#$tag",
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = 9.dp, vertical = 4.dp),
        )
    }
}

/** Solid terracotta brand CTA button with architectural 12dp corners (matching iOS & Desktop). */
@Composable
fun OsmButton(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    shape: Shape = RoundedCornerShape(12.dp),
    colors: ButtonColors = ButtonDefaults.buttonColors(
        containerColor = MaterialTheme.osm.cta,
        contentColor = MaterialTheme.osm.onCta,
    ),
    contentPadding: PaddingValues = ButtonDefaults.ContentPadding,
    content: @Composable RowScope.() -> Unit,
) {
    Button(
        onClick = onClick,
        modifier = modifier,
        enabled = enabled,
        shape = shape,
        colors = colors,
        contentPadding = contentPadding,
        content = content,
    )
}

/** Outlined secondary button with architectural 12dp corners (matching iOS & Desktop). */
@Composable
fun OsmOutlinedButton(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    shape: Shape = RoundedCornerShape(12.dp),
    contentPadding: PaddingValues = ButtonDefaults.ContentPadding,
    content: @Composable RowScope.() -> Unit,
) {
    OutlinedButton(
        onClick = onClick,
        modifier = modifier,
        enabled = enabled,
        shape = shape,
        contentPadding = contentPadding,
        content = content,
    )
}

/** A rounded block that groups rows, as the desktop's record card does. */
@Composable
fun Card(modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        content = content,
    )
}

/** Calm sentence-case section heading over a group of rows. */
@Composable
fun SectionLabel(text: String, modifier: Modifier = Modifier) {
    Text(
        text,
        style = MaterialTheme.typography.labelLarge,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = modifier.padding(start = 4.dp, top = 8.dp, bottom = 2.dp).semantics { heading() },
    )
}

/** Rows in a [Card], with a hairline between them. */
@Composable
fun CardRows(rows: List<@Composable () -> Unit>, modifier: Modifier = Modifier) {
    if (rows.isEmpty()) return
    Card(modifier) {
        Column {
            rows.forEachIndexed { index, row ->
                if (index > 0) HorizontalDivider(Modifier.padding(horizontal = 16.dp), color = MaterialTheme.colorScheme.outlineVariant)
                row()
            }
        }
    }
}

/** A single labelled record row designed to live inside [CardRows]. */
@Composable
fun FieldRow(
    label: String,
    value: String,
    tag: String? = null,
    monospace: Boolean = false,
    action: @Composable () -> Unit = {},
) {
    Row(
        Modifier.fillMaxWidth().padding(start = 16.dp, top = 12.dp, bottom = 12.dp, end = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                label,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                value,
                style = MaterialTheme.typography.bodyLarge,
                fontFamily = if (monospace) MaterialTheme.osm.mono else null,
                modifier = tag?.let { Modifier.testTag(it) } ?: Modifier,
            )
        }
        action()
    }
}

/** A line of a settings list: a title with a help text under it, and a control to the right. */
@Composable
fun SettingRow(title: String, help: String? = null, modifier: Modifier = Modifier, control: @Composable () -> Unit) {
    Row(
        modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            help?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
        }
        control()
    }
}

/** The mark of a row that opens something. */
@Composable
fun Chevron() {
    Text(
        "›",
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        fontSize = 18.sp,
        fontWeight = FontWeight.Medium,
        modifier = Modifier.clearAndSetSemantics { },
    )
}

/** Semantic allowlist of vault badge colors matching `osm_vault_core::VAULT_BADGE_COLORS`. */
val VAULT_BADGE_COLOR_KEYS: List<String> =
    listOf("cobalt", "amber", "emerald", "rose", "violet", "teal", "coral", "slate")

/** Dot/ink color for a semantic vault badge key, tuned for light & dark themes. */
@Composable
fun vaultBadgeDotColor(key: String): Color {
    val dark = MaterialTheme.osm.dark
    return when (key) {
        "amber" -> if (dark) Color(0xFFE6B46E) else Color(0xFF9C5E14)
        "emerald" -> if (dark) Color(0xFF68C995) else Color(0xFF1F7A4D)
        "rose" -> if (dark) Color(0xFFF08CA8) else Color(0xFFB52B57)
        "violet" -> if (dark) Color(0xFFB79CF2) else Color(0xFF623EB8)
        "teal" -> if (dark) Color(0xFF5DC4C2) else Color(0xFF14767A)
        "coral" -> if (dark) Color(0xFFF29674) else Color(0xFFC24A24)
        "slate" -> if (dark) Color(0xFFA7B2C2) else Color(0xFF526072)
        else -> if (dark) Color(0xFF7CB4F8) else Color(0xFF215DB8) // cobalt
    }
}

/** Small colored dot identifying a vault workspace. */
@Composable
fun VaultDot(colorKey: String, size: Dp = 9.dp) {
    Box(
        Modifier
            .size(size)
            .background(vaultBadgeDotColor(colorKey), CircleShape)
            .clearAndSetSemantics { },
    )
}

/** Compact `[Vault name]` badge used in unified multi-vault autofill & remote prompts. */
@Composable
fun VaultBadge(name: String, colorKey: String, modifier: Modifier = Modifier) {
    val dot = vaultBadgeDotColor(colorKey)
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(6.dp),
        color = dot.copy(alpha = 0.14f),
        border = BorderStroke(1.dp, dot.copy(alpha = 0.35f)),
    ) {
        Row(
            Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(5.dp),
        ) {
            VaultDot(colorKey, size = 7.dp)
            Text(
                name,
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.SemiBold,
                color = dot,
            )
        }
    }
}

/** Quiet hint shown when one or more configured vaults are locked during unified autofill. */
@Composable
fun LockedVaultHint(lockedCount: Int, modifier: Modifier = Modifier) {
    if (lockedCount <= 0) return
    Text(
        if (lockedCount == 1) {
            tr("1 locked vault not searched")
        } else {
            tr("{count} locked vaults not searched", "count" to lockedCount)
        },
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = modifier.testTag("locked-vault-hint"),
    )
}
