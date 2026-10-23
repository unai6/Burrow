# Running the burrow server on an Azure VM

The burrow server is one Linux binary with no cloud-specific code, so any Linux VM with a public IP works. On Azure, the product is **Azure Virtual Machines**: a Linux VM of size **B1s** (Standard_B1s: 1 vCPU, 1 GiB RAM). It's the only VM size included in the Azure free account, and it's enough for burrow.

## What's free

- An **Azure free account** includes the B1s for **12 months, up to 750 hours a month**. The hours reset monthly, and 750 is enough to run one VM non-stop.
- It only stays free if the image and OS disk sizes meet the free criteria. Keep the free-eligible disk the portal suggests.
- You also get a $200 credit that must be used within the first 30 days. After that, Azure only charges you if you upgrade to pay-as-you-go and use services that aren't free.
- It's unconfirmed whether the **public IP** is included for free. Check the cost estimate before creating the VM; it may cost a few dollars a month.
- After the 12 months, a B1s costs roughly $8–15 a month. Oracle's Always Free tier has no Azure equivalent.

Offers change, so check the current terms on Azure's site.

## Create the VM in the Azure portal

1. Sign up at the [Azure free account page](https://azure.microsoft.com/en-us/pricing/purchase-options/azure-account), then open **portal.azure.com**.
2. Search for **Virtual machines** → **Create** → **Azure virtual machine**.
3. On **Basics**:
   - **Image:** Ubuntu Server 24.04 LTS
   - **Size:** Standard_B1s (labelled as free-eligible)
   - **Authentication:** SSH public key, user `azureuser`
   - **Inbound ports:** SSH (22)
4. On **Disks**, keep a free-eligible OS disk.
5. **Review + create** → **Create**.

## Open burrow's ports

Open the VM → **Networking** → **Add inbound port rule**, once for each port:

| Port | Used for |
| --- | --- |
| TCP 80 | HTTP, redirects to HTTPS |
| TCP 443 | HTTPS, the public tunnel URLs |
| TCP 4443 | Tunnel clients (`burrow http` and the macOS app) |

## Point your domain at it

1. Copy the VM's **public IP**. In its public IP resource, set the assignment to **Static**, otherwise the IP can change after the VM stops and starts.
2. In your DNS provider, point both records at that IP:

| Name | Type | Value |
| --- | --- | --- |
| `tunnel.example.com` | A | the VM's public IP |
| `*.tunnel.example.com` | A | the VM's public IP |

## Install burrow

```bash
ssh azureuser@<public-ip>
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh   # Rust, to build burrow
```

Then follow the README's server setup from **Accounts** through **Running as a systemd service**: certificate, `burrow user add`, and `deploy/burrow.service`.

To deploy updates from your Mac:

```bash
make deploy HOST=azureuser@<public-ip>
```

## Moving from another provider

1. Set up the Azure VM as above, including the certificate and users. Copy `/etc/burrow/users.json` and `/var/lib/burrow/claims.json` from the old server to keep the accounts and name ownership.
2. Change the DNS records to the new IP.
3. Once tunnels work through the new server, delete the old VM.

The macOS app and `burrow http` connect by name (`tunnel.example.com`), so nobody needs to change their settings.

## Sources

- [Azure free account / pay as you go](https://azure.microsoft.com/en-us/pricing/purchase-options/azure-account)
- [Azure VM free tier limit – Microsoft Q&A](https://learn.microsoft.com/en-us/answers/questions/951218/azure-vm-free-tier-limit)
- [Azure Free Tier – Microsoft Q&A](https://learn.microsoft.com/en-us/answers/questions/1191439/azure-free-tier)
- [Azure B1 virtual machines time limit and conditions – Microsoft Q&A](https://learn.microsoft.com/en-us/answers/questions/1218980/azure-b1-virtual-machines-time-limit-and-condition)
- [Free Virtual Machine – Estimated Price – Microsoft Q&A](https://learn.microsoft.com/en-us/answers/questions/1339060/free-virtual-machine-estimated-price)
