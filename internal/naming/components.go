package naming

// componentMakers names companies whose products are chips and radio modules
// that other manufacturers build into finished devices. A model value that
// starts with one of these names describes a part, not a product (see
// IsComponent).
//
// Written for Tessera. Each entry rests on the company's own published
// description of what it sells, at the site given beside it; NOTICE.md records
// the table. An entry belongs here only when that description is chips or
// modules: a company that also sells finished devices under its own name, such
// as a PC or phone maker with in-house Wi-Fi silicon, is left out, because a
// model that starts with its name is usually one of those devices.
//
// The measurement behind the rule: on the QA network, a controller's
// fingerprint database named a Wi-Fi module's chip family as the model of
// several unrelated devices that share that module (2.0 E5).
var componentMakers = []string{
	// Wi-Fi and Bluetooth chips and modules.
	"Espressif",            // espressif.com: Wi-Fi and Bluetooth SoCs and modules
	"Realtek",              // realtek.com: network and wireless ICs
	"MediaTek",             // mediatek.com: SoCs, including Wi-Fi chipsets
	"Broadcom",             // broadcom.com: semiconductors, including Wi-Fi chips
	"Qualcomm Atheros",     // qualcomm.com: wireless connectivity chips
	"Atheros",              // Wi-Fi chipset maker, now part of Qualcomm
	"Murata",               // murata.com: electronic components and wireless modules
	"AzureWave",            // azurewave.com: wireless modules
	"Universal Scientific", // usiglobal.com: electronic design and module manufacturing
	"Lite-On",              // liteon.com: optoelectronics, power and wireless modules
	"Silicon Laboratories", // silabs.com: wireless SoCs and modules
	"Silicon Labs",         // the same company's short name
	"Texas Instruments",    // ti.com: semiconductors, including wireless MCUs
	"Nordic Semiconductor", // nordicsemi.com: Bluetooth, Wi-Fi and cellular IoT chips
	"Infineon",             // infineon.com: semiconductors, including Wi-Fi chips
	"Cypress Semiconductor",
	"Marvell",     // marvell.com: data infrastructure semiconductors
	"Microchip",   // microchip.com: microcontrollers and wireless modules
	"Bouffalo",    // bouffalolab.com: Wi-Fi and Bluetooth SoCs
	"Beken",       // bekencorp.com: wireless connectivity chips
	"WinnerMicro", // winnermicro.com: Wi-Fi SoCs

	// Cellular modules.
	"Quectel",         // quectel.com: cellular and GNSS modules
	"Sierra Wireless", // sierrawireless.com: cellular modules
	"Telit",           // telit.com: cellular IoT modules
	"u-blox",          // u-blox.com: positioning and cellular modules
	"Fibocom",         // fibocom.com: cellular modules
	"SIMCom",          // simcom.com: cellular modules
	"Sequans",         // sequans.com: cellular IoT chips and modules
}
