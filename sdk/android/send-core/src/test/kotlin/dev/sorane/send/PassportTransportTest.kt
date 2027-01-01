// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import uniffi.send_crypto_ffi.PassportReadException
import uniffi.send_crypto_ffi.PassportTransport
import uniffi.send_crypto_ffi.readPassportDg1
import uniffi.send_crypto_ffi.readPassportMikakiLinkOnly

class PassportTransportTest {
    @Test
    fun passesApdusAndReturnsTheRustErrorThroughUniFfi() {
        val commands = mutableListOf<ByteArray>()
        val card = object : PassportTransport {
            override fun transceive(command: ByteArray): ByteArray {
                commands += command
                return if (commands.size == 1) byteArrayOf(0x90.toByte(), 0) else byteArrayOf(0x69, 0x82.toByte())
            }
        }
        assertFailsWith<PassportReadException.AccessFailed> {
            readPassportDg1("L898902C36UTO7408122F1204159ZE184226B<<<<<10", card, 261u)
        }
        assertEquals(2, commands.size)
        assertContentEquals(byteArrayOf(0, 0xa4.toByte(), 0, 0x0c, 2, 0x3f, 0), commands[0])
        assertContentEquals(byteArrayOf(0, 0xa4.toByte(), 2, 0x0c, 2, 1, 0x1c), commands[1])
    }

    @Test
    fun mikakiLinkOnlyPassesApdusAndReturnsRustErrorThroughUniFfi() {
        val commands = mutableListOf<ByteArray>()
        val card = object : PassportTransport {
            override fun transceive(command: ByteArray): ByteArray {
                commands += command
                return if (commands.size == 1) byteArrayOf(0x90.toByte(), 0) else byteArrayOf(0x69, 0x82.toByte())
            }
        }
        assertFailsWith<PassportReadException.AccessFailed> {
            readPassportMikakiLinkOnly("L898902C36UTO7408122F1204159ZE184226B<<<<<10", card, 261u)
        }
        assertEquals(2, commands.size)
        assertContentEquals(byteArrayOf(0, 0xa4.toByte(), 0, 0x0c, 2, 0x3f, 0), commands[0])
        assertContentEquals(byteArrayOf(0, 0xa4.toByte(), 2, 0x0c, 2, 1, 0x1c), commands[1])
    }
}
