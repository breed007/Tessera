package naming

// componentMakers names companies whose products are chips and radio modules
// that other manufacturers build into finished devices. A model value that
// starts with one of these names describes a part, not a product (see
// IsComponent).
//
// Written for Tessera. Each entry rests on the company's own published
// description of what it sells, at the site given beside it; NOTICE.md records
// the table.
//
// The rule for membership: a company is listed only when everything it sells
// under its own name is chips, radio modules, or development boards for them.
// A wrong entry empties the model of a real product, which is worse than
// showing a part's name, so these are left out:
//
//   - a company that also sells finished devices under its own name (routers,
//     calculators, PCs, phones, printers, peripherals), because a model that
//     starts with its name is often one of them;
//   - a name that is also an ordinary word or another company's name, because
//     a model can start with it by coincidence.
//
// Makers of modules that fail the rule (several do) are simply not named;
// the cost is that their part names can still reach the hardware line.
//
// The measurement behind the rule: on the QA network, a controller's
// fingerprint database named a Wi-Fi module's chip family as the model of
// several unrelated devices that share that module (2.0 E5).
var componentMakers = []string{
	// Wi-Fi and Bluetooth chips and modules.
	"Espressif",             // espressif.com: Wi-Fi and Bluetooth SoCs, modules and dev kits
	"Realtek",               // realtek.com: network and wireless ICs
	"MediaTek",              // mediatek.com: SoCs, including Wi-Fi chipsets
	"Broadcom",              // broadcom.com: semiconductors, including Wi-Fi chips
	"Qualcomm Atheros",      // qualcomm.com: wireless connectivity chips
	"Atheros",               // Wi-Fi chipset maker, now part of Qualcomm
	"AzureWave",             // azurewave.com: wireless modules
	"Universal Scientific",  // usiglobal.com: design and manufacturing for other brands
	"Silicon Laboratories",  // silabs.com: wireless SoCs and modules
	"Silicon Labs",          // the same company's short name
	"Nordic Semiconductor",  // nordicsemi.com: Bluetooth, Wi-Fi and cellular IoT chips
	"Infineon",              // infineon.com: semiconductors, including Wi-Fi chips
	"Cypress Semiconductor", // Wi-Fi and Bluetooth chips, now part of Infineon
	"Marvell",               // marvell.com: data infrastructure semiconductors
	"Bouffalo",              // bouffalolab.com: Wi-Fi and Bluetooth SoCs
	"Beken",                 // bekencorp.com: wireless connectivity chips
	"WinnerMicro",           // winnermicro.com: Wi-Fi SoCs

	// Cellular modules.
	"Quectel", // quectel.com: cellular and GNSS modules
	"Telit",   // telit.com: cellular IoT modules
	"u-blox",  // u-blox.com: positioning and cellular modules
	"Fibocom", // fibocom.com: cellular modules
	"SIMCom",  // simcom.com: cellular modules
	"Sequans", // sequans.com: cellular IoT chips and modules
}
