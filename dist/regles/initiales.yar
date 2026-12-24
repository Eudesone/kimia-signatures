/*
    KIMIA Security - regles initiales (version 1 du paquet de mises a jour)
    Regle volontairement prudente : le fichier de test standard EICAR.
    Les versions suivantes ajouteront les empreintes et regles agregees
    des flux publics de menaces (GitHub Actions).
*/

rule KIMIA_EICAR_Test_File
{
    meta:
        description = "Fichier de test antivirus standard EICAR (inoffensif)"
        auteur = "KIMIA Security"
        fiabilite = true
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}
