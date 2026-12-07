package com.nightjar.atak

import android.content.Context
import android.content.Intent
import com.atakmap.android.dropdown.DropDownMapComponent
import com.atakmap.android.maps.MapView

/**
 * Nightjar ATAK plugin entry point.
 *
 * Registers the DropDownReceiver and any map overlays.
 * Does not hold keys or issue approvals.
 */
class NightjarMapComponent : DropDownMapComponent() {

    override fun onCreate(
        context: Context,
        intent: Intent,
        view: MapView
    ) {
        super.onCreate(context, intent, view)
        // TODO: register NightjarDropDownReceiver
        // TODO: register any map overlays for home/destination markers
    }
}
