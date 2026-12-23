package com.securecrypt.desktop

import kotlin.system.exitProcess

fun main(args: Array<String>) {
    if (args.isEmpty() && !java.awt.GraphicsEnvironment.isHeadless()) Gui.show() else exitProcess(Cli.run(args.toList()))
}
