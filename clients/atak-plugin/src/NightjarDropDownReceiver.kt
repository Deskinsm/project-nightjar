package com.nightjar.atak

import android.content.Context
import android.content.Intent
import android.view.View
import com.atakmap.android.dropdown.DropDown.OnStateListener
import com.atakmap.android.dropdown.DropDownReceiver
import com.atakmap.android.maps.MapView

/**
 * UI surface for the Nightjar validation client.
 *
 * Lets the operator pick home + destination (or use self marker),
 * then calls the Phase 0 validation service and displays the result.
 */
class NightjarDropDownReceiver(
    mapView: MapView,
    private val pluginContext: Context
) : DropDownReceiver(mapView), OnStateListener {

    override fun onReceive(context: Context, intent: Intent) {
        // TODO: inflate layout, wire buttons, call NightjarValidationClient
    }

    override fun onDropDownSelectionRemoved() {}
    override fun onDropDownVisible(visible: Boolean) {}
    override fun onDropDownSizeChanged(width: Double, height: Double) {}
    override fun onDropDownClose() {}
}
