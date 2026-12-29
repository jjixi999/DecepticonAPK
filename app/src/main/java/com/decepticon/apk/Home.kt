// Decepticon APK Analysis™ © 2026 Shan Yamiguchi. All rights reserved.
// Created with Claude. Design by ChatGPT.
package com.decepticon.apk

import android.graphics.BitmapFactory
import android.provider.Settings
import androidx.compose.foundation.*
import androidx.compose.foundation.interaction.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CutCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.*
import androidx.compose.ui.draw.*
import androidx.compose.ui.geometry.*
import androidx.compose.ui.graphics.*
import androidx.compose.ui.graphics.drawscope.*
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.*
import androidx.compose.ui.text.font.*
import androidx.compose.ui.unit.*
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.delay
import kotlin.math.*

val Purple = Color(0xFFB026FF)
val Dark = Color(0xFF07010F)

@Composable
fun Home(onUpload: () -> Unit) {
    val context = LocalContext.current
    val owner = LocalLifecycleOwner.current
    val time = remember { mutableFloatStateOf(0f) }
    LaunchedEffect(owner) {
        owner.lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            if (Settings.Global.getFloat(context.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f) > 0f)
                while (true) { delay(33); time.floatValue += 0.033f }
        }
    }
    val art = remember { BitmapFactory.decodeResource(context.resources, R.drawable.robot) }
    val columns = 16
    val rows = 20
    val mesh = remember { FloatArray((columns + 1) * (rows + 1) * 2) }

    Column(Modifier.fillMaxSize().background(Dark), horizontalAlignment = Alignment.CenterHorizontally) {
        Canvas(Modifier.fillMaxWidth().weight(1f).clipToBounds()) {
            val t = time.floatValue
            val scale = max(size.width / art.width, size.height / art.height)
            val left = (size.width - art.width * scale) / 2
            fun at(x: Float, y: Float) = Offset(left + x * scale, y * scale)
            fun bump(x: Float, y: Float, cx: Float, cy: Float, r: Float) = exp(-((x - cx).pow(2) + (y - cy).pow(2)) / (r * r))
            var i = 0
            for (row in 0..rows) for (column in 0..columns) {
                val x = art.width * column / columns.toFloat()
                val y = art.height * row / rows.toFloat()
                val head = bump(x, y, 425f, 290f, 140f)
                val shoulders = bump(x, y, 170f, 560f, 190f) + bump(x, y, 700f, 560f, 190f)
                val p = at(x + head * 5f * sin(t * .7f), y + head * 3f * sin(t * 1.1f) - shoulders * 7f * sin(t * 1.5f))
                mesh[i++] = p.x
                mesh[i++] = p.y
            }
            drawContext.canvas.nativeCanvas.drawBitmapMesh(art, columns, rows, mesh, 0, null, 0, null)
            val pulse = .5f + .5f * sin(t * 2.2f)
            fun glow(c: Offset, r: Float, a: Float) = drawCircle(
                Brush.radialGradient(listOf(Purple.copy(alpha = a), Color.Transparent), c, r), r, c, blendMode = BlendMode.Plus)
            for (n in 0..6) {
                val phase = (t * .05f + n / 7f) % 1f
                glow(at(n * 140f + 50f * sin(t * .4f + n), 1000f - phase * 800f), 190f * scale, .22f * sin(phase * PI.toFloat()))
            }
            glow(at(405f, 330f), 45f * scale, .3f + .6f * pulse)
            glow(at(510f, 342f), 45f * scale, .3f + .6f * pulse)
            glow(at(515f, 630f), 150f * scale, .12f + .25f * pulse)
            for (n in 0..2) {
                val r = (330f + n * 55f) * scale
                drawArc(Purple.copy(alpha = .5f), t * (12f + n * 6f) * (if (n == 1) -1 else 1), 55f, false,
                    at(430f, 330f) - Offset(r, r), Size(r * 2, r * 2), style = Stroke(2.dp.toPx()), blendMode = BlendMode.Plus)
            }
            for (n in 0..35) {
                val phase = (t * (.04f + n % 5 * .012f) + n * .137f) % 1f
                drawCircle(Color(0xFFE2A8FF).copy(alpha = sin(phase * PI.toFloat())), (1 + n % 3).dp.toPx() * .8f,
                    Offset((n * 97 % 100) / 100f * size.width, size.height * (1 - phase)))
            }
            drawRect(Brush.verticalGradient(listOf(Color.Transparent, Dark), size.height * .82f, size.height))
        }
        val silver = Brush.verticalGradient(listOf(Color.White, Color(0xFF9D9AAE), Color.White))
        val violet = Brush.verticalGradient(listOf(Color(0xFFD774FF), Color(0xFF7A00E6)))
        val title = TextStyle(fontSize = 38.sp, fontWeight = FontWeight.Black, fontStyle = FontStyle.Italic)
        Text("DECEPTICON", style = title.copy(brush = silver), maxLines = 1)
        Row {
            Text("APK ", style = title.copy(brush = silver), maxLines = 1)
            Text("ANALYSIS", style = title.copy(brush = violet), maxLines = 1)
        }
        val press = remember { MutableInteractionSource() }
        val pressed by press.collectIsPressedAsState()
        val shape = CutCornerShape(28.dp)
        Box(Modifier.padding(24.dp, 28.dp, 24.dp, 48.dp).fillMaxWidth().height(92.dp).clip(shape)
            .background(if (pressed) Color(0xFF4B0A80) else Color(0xFF16002B))
            .drawWithContent {
                drawContent()
                val x = (time.floatValue * .35f % 1f) * size.width * 2 - size.width / 2
                val light = Brush.linearGradient(listOf(Purple, Color.White, Purple), Offset(x, 0f), Offset(x + size.width / 3, 0f))
                drawOutline(shape.createOutline(size, layoutDirection, this), light, style = Stroke(6.dp.toPx()))
            }
            .clickable(press, null, onClick = onUpload), contentAlignment = Alignment.Center) {
            Text("⤒  |  UPLOAD APK", style = TextStyle(brush = silver, fontSize = 24.sp, fontWeight = FontWeight.Bold, letterSpacing = 2.sp))
        }
    }
}
